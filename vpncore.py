# -*- coding: utf-8 -*-
"""
vpncore — منطق البرنامج بدون واجهة رسومية:
جلب القوائم، فحص الخوادم (بروتوكول OpenVPN الحقيقي)، التقييم الذكي،
قاعدة البيانات الدائمة، الإعدادات، وفحوصات صحة النفق.
"""
import base64
import csv
import io
import json
import os
import re
import shutil
import socket
import ssl
import struct
import subprocess
import time
import urllib.error
import urllib.request
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, as_completed, wait
from dataclasses import asdict, dataclass, fields
from pathlib import Path

APP = "vpngate-gui"
HOME = Path.home()
CACHE_DIR = Path(os.environ.get("XDG_CACHE_HOME", HOME / ".cache")) / APP
DATA_DIR = Path(os.environ.get("XDG_DATA_HOME", HOME / ".local/share")) / APP
CONF_DIR = Path(os.environ.get("XDG_CONFIG_HOME", HOME / ".config")) / APP
LEGACY_CACHE = CACHE_DIR / "servers.csv"
DB_FILE = DATA_DIR / "servers.json"
SETTINGS_FILE = CONF_DIR / "settings.json"

API_URLS = [
    "http://www.vpngate.net/api/iphone/",
    "https://www.vpngate.net/api/iphone/",
]
# مرآة GitHub المبنية بوركفلو refresh-list (تعمل حتى لو حُجب vpngate.net نفسه)
DEFAULT_MIRRORS = ["https://raw.githubusercontent.com/bttmv/3vpngate/data/servers.csv"]
CIPHERS = "AES-256-GCM:AES-128-GCM:AES-128-CBC"
GENERIC_TARGETS = [("1.1.1.1", 443), ("8.8.8.8", 443), ("9.9.9.9", 443)]
SO_BINDTODEVICE = getattr(socket, "SO_BINDTODEVICE", 25)

# توجيهات خطيرة تُحذف من ملفات الخوادم العامة قبل تشغيلها
DANGEROUS = {
    "up", "down", "down-pre", "route-up", "route-pre-down", "tls-verify",
    "ipchange", "client-connect", "client-disconnect", "learn-address",
    "auth-user-pass-verify", "up-restart", "plugin", "script-security",
    "setenv", "setenv-safe", "management", "management-client",
    "management-hold", "management-client-user", "management-client-group",
    "cd", "chroot", "daemon", "log", "log-append", "writepid", "status",
    "config", "providers", "engine", "tmp-dir",
}

DEFAULT_SETTINGS = {
    "sources": [],              # روابط CSV إضافية (مثل مرآة GitHub)
    "proxy": "",                # http://host:port لجلب القوائم
    "backend": "auto",          # auto | nm | direct
    "tcp443_only": True,
    "alive_only": True,
    "watch_sites": [],          # مواقعك المهمة: host أو host:port
    "probe_interval": 4,        # ثوانٍ بين فحوصات صحة النفق
    "fail_threshold": 3,        # فحوصات فاشلة متتالية قبل التحويل
    "connect_timeout": 80,      # مهلة محاولة اتصال واحدة (VPN Gate عبر TCP قد يبطئ)
    "verify_after_connect": True,  # تحقق من مرور البيانات بعد الاتصال
    "max_candidates": 12,       # عدد المرشحين في كل دورة
    "failover_on_site_fail": True,
    "notify": True,
    "autoconnect_on_start": False,
    "autostart": False,
}


# --------------------------------------------------------------------------
# أدوات النظام
# --------------------------------------------------------------------------
def find_bin(name):
    extra = ":/usr/sbin:/sbin:/usr/local/sbin:/usr/local/bin"
    return shutil.which(name, path=os.environ.get("PATH", "") + extra)


def nm_openvpn_available():
    if not find_bin("nmcli"):
        return False
    for d in ("/usr/lib/NetworkManager/VPN", "/etc/NetworkManager/VPN",
              "/usr/lib64/NetworkManager/VPN"):
        if (Path(d) / "nm-openvpn-service.name").exists():
            return True
    return False


def pick_backend(pref="auto"):
    """يُرجع 'nm' أو 'direct' أو None إن لم تتوفر أي أداة."""
    nm, direct = nm_openvpn_available(), bool(find_bin("openvpn"))
    if pref == "nm" and nm:
        return "nm"
    if pref == "direct" and direct:
        return "direct"
    if nm:
        return "nm"
    return "direct" if direct else None


def openvpn_version(exe):
    try:
        out = subprocess.run([exe, "--version"], capture_output=True, text=True,
                             timeout=10).stdout
        m = re.search(r"OpenVPN (\d+)\.(\d+)", out)
        if m:
            return int(m.group(1)), int(m.group(2))
    except Exception:
        pass
    return (2, 5)


def nm_active(name):
    try:
        out = subprocess.run(["nmcli", "-t", "-f", "NAME", "connection", "show",
                              "--active"], capture_output=True, text=True,
                             timeout=8).stdout
        return name in out.splitlines()
    except Exception:
        return True  # لا نحكم بالفشل إذا تعذّر الفحص نفسه


def physical_iface():
    """واجهة الإنترنت الأصلية (خارج النفق) من جدول المسارات."""
    best = None
    try:
        for line in Path("/proc/net/route").read_text().splitlines()[1:]:
            f = line.split()
            if len(f) < 8:
                continue
            iface, dest, flags, metric, mask = f[0], f[1], int(f[3], 16), int(f[6]), f[7]
            if dest == "00000000" and mask == "00000000" and flags & 2 \
                    and not iface.startswith(("tun", "tap", "wg", "ppp")):
                if best is None or metric < best[0]:
                    best = (metric, iface)
    except Exception:
        pass
    return best[1] if best else None


def find_tun_iface():
    best = None
    try:
        for p in Path("/sys/class/net").iterdir():
            if p.name.startswith(("tun", "tap")):
                if (p / "operstate").read_text().strip() == "down":
                    continue
                idx = int((p / "ifindex").read_text())
                if best is None or idx > best[0]:
                    best = (idx, p.name)
    except Exception:
        pass
    return best[1] if best else None


def set_autostart(enabled, exe="vpngate-gui"):
    p = Path(os.environ.get("XDG_CONFIG_HOME", HOME / ".config")) / "autostart" / "vpngate-gui.desktop"
    if not enabled:
        try:
            p.unlink()
        except FileNotFoundError:
            pass
        return
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(
        "[Desktop Entry]\nType=Application\nName=VPN Gate GUI\n"
        f"Exec={exe} --minimized --auto\nIcon=network-vpn\nTerminal=false\n"
        "X-GNOME-Autostart-enabled=true\n", encoding="utf-8")


# --------------------------------------------------------------------------
# نموذج الخادم والتحليل
# --------------------------------------------------------------------------
@dataclass
class Server:
    host: str = ""
    ip: str = ""
    score: int = 0
    ping: int = 0
    speed: int = 0
    country: str = ""
    cc: str = ""
    sessions: int = 0
    config: str = ""
    proto: str = "udp"
    port: int = 1194
    uptime: int = 0
    first_seen: float = 0.0
    last_seen: float = 0.0
    ok: int = 0
    fail: int = 0
    last_ok: float = 0.0
    last_fail: float = 0.0
    probe: str = ""          # "" لم يُفحص | ovpn | tcp | down
    rtt: float = -1.0
    fav: bool = False
    ban: bool = False
    down_streak: int = 0     # فحوصات فاشلة متتالية

    @property
    def key(self):
        return f"{self.ip}|{self.proto}|{self.port}"

    @property
    def alive(self):
        return None if not self.probe else self.probe != "down"


def _i(v):
    try:
        return int(float(v))
    except Exception:
        return 0


def detect_proto_port(cfg):
    proto, port = "udp", 1194
    m = re.search(r"^\s*proto\s+(\w+)", cfg, re.M)
    if m:
        proto = m.group(1).lower().replace("-client", "")
    m = re.search(r"^\s*remote\s+\S+\s+(\d+)", cfg, re.M)
    if m:
        port = int(m.group(1))
    return proto, port


def has_tls_wrap(cfg):
    return bool(re.search(r"^\s*(<tls-auth>|<tls-crypt|tls-auth\s|tls-crypt)", cfg, re.M))


def parse_list(text):
    lines = [l for l in text.replace("\r", "").split("\n")
             if l.strip() and not l.startswith("*")]
    if lines and lines[0].startswith("#"):
        lines[0] = lines[0][1:]
    out = []
    for r in csv.DictReader(io.StringIO("\n".join(lines))):
        try:
            b64 = r.get("OpenVPN_ConfigData_Base64") or ""
            if not b64:
                continue
            cfg = base64.b64decode(b64).decode("utf-8", "replace")
            proto, port = detect_proto_port(cfg)
            out.append(Server(
                host=r.get("HostName", ""), ip=r.get("IP", ""),
                score=_i(r.get("Score")), ping=_i(r.get("Ping")),
                speed=_i(r.get("Speed")), country=r.get("CountryLong", ""),
                cc=r.get("CountryShort", ""), sessions=_i(r.get("NumVpnSessions")),
                uptime=_i(r.get("Uptime")), config=cfg, proto=proto, port=port))
        except Exception:
            continue
    return out


CSV_HEADER = ["HostName", "IP", "Score", "Ping", "Speed", "CountryLong",
              "CountryShort", "NumVpnSessions", "Uptime", "TotalUsers",
              "TotalTraffic", "LogType", "Operator", "Message",
              "OpenVPN_ConfigData_Base64"]


def build_csv(servers):
    """نفس صيغة VPN Gate الأصلية، فيُستورد في أي نسخة من البرنامج."""
    buf = io.StringIO()
    buf.write("*vpn_servers\n")
    w = csv.writer(buf, lineterminator="\n")
    w.writerow(["#" + CSV_HEADER[0]] + CSV_HEADER[1:])
    for x in servers:
        b64 = base64.b64encode(x.config.encode("utf-8")).decode()
        w.writerow([x.host, x.ip, x.score, x.ping, x.speed, x.country, x.cc,
                    x.sessions, x.uptime, 0, 0, "", "", "", b64])
    buf.write("*\n")
    return buf.getvalue()


def sanitize_config(cfg):
    out = []
    for line in cfg.replace("\r", "").split("\n"):
        s = line.strip()
        if s and not s.startswith(("#", ";", "<")):
            tok = s.split(None, 1)[0].lower().lstrip("-")
            if tok in DANGEROUS:
                continue
        out.append(line)
    return "\n".join(out).rstrip() + "\n"


# --------------------------------------------------------------------------
# الجلب
# --------------------------------------------------------------------------
def fetch_text(url, proxy="", timeout=25):
    handlers = []
    if proxy:
        handlers.append(urllib.request.ProxyHandler({"http": proxy, "https": proxy}))
    opener = urllib.request.build_opener(*handlers)
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
    with opener.open(req, timeout=timeout) as r:
        return r.read().decode("utf-8", "replace")


def explain_error(e):
    if isinstance(e, urllib.error.HTTPError):
        return f"HTTP {e.code}"
    s = str(getattr(e, "reason", e)).lower()
    if "name or service" in s or "temporary failure" in s or "getaddrinfo" in s:
        return "فشل DNS (الدومين محجوب أو لا يوجد إنترنت)"
    if "timed out" in s:
        return "انتهت المهلة (غالباً حجب على مستوى الاتصال)"
    if "reset" in s:
        return "أُعيد ضبط الاتصال (حجب DPI محتمل)"
    if "refused" in s:
        return "رُفض الاتصال"
    if "ssl" in s or "certificate" in s:
        return "خطأ TLS (تدخّل في الاتصال المشفّر)"
    return str(getattr(e, "reason", e))


# --------------------------------------------------------------------------
# الفحص
# --------------------------------------------------------------------------
def _connect(ip, port, timeout, iface=None):
    fam = socket.AF_INET6 if ":" in ip else socket.AF_INET
    s = socket.socket(fam, socket.SOCK_STREAM)
    s.settimeout(timeout)
    if iface:
        try:
            s.setsockopt(socket.SOL_SOCKET, SO_BINDTODEVICE, iface.encode())
        except OSError:
            pass
    try:
        s.connect((ip, port))
    except OSError:
        s.close()
        raise
    return s


def _recv_exact(sock, n):
    buf = b""
    try:
        while len(buf) < n:
            chunk = sock.recv(n - len(buf))
            if not chunk:
                break
            buf += chunk
    except OSError:
        pass
    return buf


def hard_reset_packet():
    """P_CONTROL_HARD_RESET_CLIENT_V2: opcode 7، session id، بلا ACK."""
    return bytes([7 << 3]) + os.urandom(8) + b"\x00" + b"\x00\x00\x00\x00"


def probe_server(s, timeout=4.0, iface=None):
    """
    ('ovpn', rtt) الخادم ردّ ببروتوكول OpenVPN فعلاً
    ('tcp',  rtt) المنفذ مفتوح لكن بلا رد بروتوكول (أو يستخدم tls-auth/crypt)
    ('down', -1)  لا يستجيب
    """
    pkt = hard_reset_packet()
    try:
        if s.proto.startswith("tcp"):
            t0 = time.time()
            sock = _connect(s.ip, s.port, timeout, iface)
            rtt_conn = (time.time() - t0) * 1000
            try:
                if has_tls_wrap(s.config):
                    return "tcp", rtt_conn
                t1 = time.time()
                sock.sendall(struct.pack("!H", len(pkt)) + pkt)
                data = _recv_exact(sock, 3)
                if len(data) == 3 and (data[2] >> 3) == 8:
                    return "ovpn", (time.time() - t1) * 1000
                return "tcp", rtt_conn
            finally:
                sock.close()
        # UDP
        fam = socket.AF_INET6 if ":" in s.ip else socket.AF_INET
        sock = socket.socket(fam, socket.SOCK_DGRAM)
        sock.settimeout(timeout)
        try:
            if iface:
                try:
                    sock.setsockopt(socket.SOL_SOCKET, SO_BINDTODEVICE, iface.encode())
                except OSError:
                    pass
            t0 = time.time()
            sock.sendto(pkt, (s.ip, s.port))
            data, _ = sock.recvfrom(512)
            if data and (data[0] >> 3) == 8:
                return "ovpn", (time.time() - t0) * 1000
            return "tcp", (time.time() - t0) * 1000
        finally:
            sock.close()
    except OSError:
        return "down", -1.0


def probe_many(servers, timeout=4.0, workers=48, iface=None, progress=None):
    res, total = {}, len(servers)
    if not total:
        return res
    with ThreadPoolExecutor(max_workers=workers) as ex:
        futs = {ex.submit(probe_server, s, timeout, iface): s.key for s in servers}
        done = 0
        for f in as_completed(futs):
            try:
                res[futs[f]] = f.result()
            except Exception:
                res[futs[f]] = ("down", -1.0)
            done += 1
            if progress and (done % 5 == 0 or done == total):
                progress(done, total)
    return res


def tunnel_check_ex(iface=None, targets=GENERIC_TARGETS, timeout=5.0):
    """هل تمرّ البيانات؟ (أي هدف يكفي) → (ok, rtt_ms, {هدف: سبب الفشل})"""
    def one(t):
        st = time.time()
        try:
            s = _connect(t[0], t[1], timeout, iface)
            s.close()
            return t, (time.time() - st) * 1000, None
        except OSError as e:
            return t, -1.0, (e.strerror or str(e) or e.__class__.__name__)
    errs = {}
    ex = ThreadPoolExecutor(max_workers=len(targets))
    try:
        pending = {ex.submit(one, t) for t in targets}
        while pending:
            done, pending = wait(pending, timeout=timeout + 1, return_when=FIRST_COMPLETED)
            if not done:
                break
            for f in done:
                t, rtt, err = f.result()
                if err is None:
                    return True, rtt, errs
                errs[f"{t[0]}:{t[1]}"] = err
        return False, -1.0, errs
    finally:
        ex.shutdown(wait=False)


def tunnel_check(iface=None, targets=GENERIC_TARGETS, timeout=2.5):
    ok, rtt, _ = tunnel_check_ex(iface, targets, timeout)
    return ok, rtt


def parse_route_get(text):
    d = {"raw": text.strip()}
    for k in ("dev", "via", "src"):
        m = re.search(rf"\b{k} (\S+)", text)
        d[k] = m.group(1) if m else None
    return d


def route_get(ip="1.1.1.1"):
    """أي واجهة يستخدمها النظام فعلاً للوصول إلى ip؟ (يكشف تعارض المسارات)"""
    exe = find_bin("ip")
    if not exe:
        return None
    try:
        out = subprocess.run([exe, "-4", "route", "get", ip], capture_output=True,
                             text=True, timeout=4).stdout
    except Exception:
        return None
    return parse_route_get(out) if out.strip() else None


def is_tunnel_dev(name):
    return bool(name) and name.startswith(("tun", "tap", "wg", "ppp"))


def site_check(spec, iface=None, timeout=5.0):
    """يختبر موقعاً: DNS + اتصال + مصافحة TLS صحيحة."""
    spec = re.sub(r"^\w+://", "", spec.strip()).split("/")[0]
    host, port = spec, 443
    if ":" in spec and spec.rsplit(":", 1)[1].isdigit():
        host, port = spec.rsplit(":", 1)[0], int(spec.rsplit(":", 1)[1])
    try:
        ip = socket.getaddrinfo(host, port, socket.AF_INET, socket.SOCK_STREAM)[0][4][0]
        s = _connect(ip, port, timeout, iface)
        if port in (443, 8443):
            ctx = ssl.create_default_context()
            s = ctx.wrap_socket(s, server_hostname=host)
        s.close()
        return True
    except (OSError, ssl.SSLError, IndexError):
        return False


# --------------------------------------------------------------------------
# المناطق
# --------------------------------------------------------------------------
_REGION_CODES = {
    "me": "AE BH EG IQ IR IL JO KW LB OM PS QA SA SY TR YE".split(),
    "eu": ("AL AD AT BY BE BA BG HR CY CZ DK EE FI FR DE GR HU IS IE IT XK LV LI LT LU MT "
           "MD MC ME NL MK NO PL PT RO RU SM RS SK SI ES SE CH UA GB VA").split(),
    "na": "US CA MX CR GT PA DO JM CU HN SV NI PR BS BZ TT HT".split(),
    "sa": "AR BO BR CL CO EC PE PY UY VE GY SR".split(),
    "oc": "AU NZ FJ PG".split(),
    "as": ("JP KR CN HK TW SG TH VN MY ID PH IN PK BD LK NP KH KZ UZ MN MM LA GE AM AZ AF "
           "KG TJ TM MO BN BT MV").split(),
    "af": "ZA NG KE MA DZ TN GH ET TZ UG LY SD SN CM CI AO MZ ZW ZM".split(),
}
REGION_OF = {cc: r for r, ccs in _REGION_CODES.items() for cc in ccs}
REGION_LABELS = [("", "كل المناطق"), ("me", "الشرق الأوسط"), ("eu", "أوروبا"),
                 ("na", "أمريكا الشمالية"), ("sa", "أمريكا الجنوبية"),
                 ("oc", "أستراليا وأوقيانوسيا"), ("as", "آسيا"), ("af", "أفريقيا"),
                 ("other", "أخرى")]


def region_of(cc):
    return REGION_OF.get((cc or "").upper(), "other")


# --------------------------------------------------------------------------
# التقييم الذكي
# --------------------------------------------------------------------------
def smart_score(s, now=None):
    now = now or time.time()
    if s.ban:
        return -1000.0
    sp = min(s.speed / 1e6, 100.0) / 100.0 * 30.0
    rtt = s.rtt if s.rtt >= 0 else 300.0
    lat = (1 - min(rtt, 600.0) / 600.0) * 20.0
    load = (1 - min(s.sessions, 300) / 300.0) * 8.0
    rel = (s.ok + 1.0) / (s.ok + s.fail + 2.0) * 20.0
    probe = {"ovpn": 12.0, "tcp": 4.0, "down": -40.0}.get(s.probe, 0.0)
    port = 4.0 if (s.proto == "tcp" and s.port == 443) else 0.0
    fav = 8.0 if s.fav else 0.0
    pen = 0.0
    if s.last_fail and now - s.last_fail < 600:
        pen = -25.0 * (1 - (now - s.last_fail) / 600.0)
    return sp + lat + load + rel + probe + port + fav + pen


# --------------------------------------------------------------------------
# قاعدة البيانات الدائمة
# --------------------------------------------------------------------------
class ServerDB:
    def __init__(self, path=DB_FILE):
        self.path = Path(path)
        self.items = {}

    def all(self):
        return list(self.items.values())

    def load(self):
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
        except Exception:
            raw = {}
        names = {f.name for f in fields(Server)}
        for d in raw.get("servers", []):
            try:
                s = Server(**{k: v for k, v in d.items() if k in names})
                self.items[s.key] = s
            except TypeError:
                pass

    def save(self):
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.path.with_suffix(".tmp")
            tmp.write_text(json.dumps(
                {"v": 1, "servers": [asdict(s) for s in self.items.values()]},
                ensure_ascii=False), encoding="utf-8")
            os.replace(tmp, self.path)
        except OSError:
            pass

    def import_legacy(self, path=LEGACY_CACHE):
        try:
            servers = parse_list(Path(path).read_text(encoding="utf-8"))
        except Exception:
            return 0
        return self.merge(servers)[0]

    def merge(self, servers, now=None):
        now = now or time.time()
        added = updated = 0
        for s in servers:
            old = self.items.get(s.key)
            if old:
                for f in ("host", "score", "ping", "speed", "country", "cc",
                          "sessions", "uptime", "config"):
                    setattr(old, f, getattr(s, f))
                old.last_seen = now
                updated += 1
            else:
                s.first_seen = s.last_seen = now
                self.items[s.key] = s
                added += 1
        return added, updated

    def prune(self, now=None, max_age=3 * 86400):
        now = now or time.time()
        dead = [k for k, s in self.items.items()
                if not s.fav and now - s.last_seen > max_age]
        for k in dead:
            del self.items[k]
        return len(dead)

    def record(self, key, ok, now=None):
        s = self.items.get(key)
        if not s:
            return
        now = now or time.time()
        if ok:
            s.ok += 1
            s.last_ok = now
        else:
            s.fail += 1
            s.last_fail = now

    def apply_probes(self, results):
        """
        يُرجع (ovpn, tcp, down, valid).
        valid=False حين يبدو الفشل شاملاً (≥85% من 20 خادماً فأكثر): هذه مشكلة في
        الشبكة الحالية (حجب/انقطاع) لا في الخوادم، فلا نغيّر حالتها السابقة.
        ولا نُسقط خادماً جيداً بفحص فاشل واحد: يلزم فشلان متتاليان.
        """
        n = len(results)
        ovpn = sum(1 for v in results.values() if v[0] == "ovpn")
        tcp = sum(1 for v in results.values() if v[0] == "tcp")
        down = n - ovpn - tcp
        valid = not (n >= 20 and down / n >= 0.85)
        if valid:
            for key, (state, rtt) in results.items():
                s = self.items.get(key)
                if not s:
                    continue
                if state == "down":
                    s.down_streak += 1
                    if s.probe in ("", "down") or s.down_streak >= 2:
                        s.probe, s.rtt = "down", -1.0
                else:
                    s.down_streak = 0
                    s.probe, s.rtt = state, rtt
        return ovpn, tcp, down, valid


# --------------------------------------------------------------------------
# الإعدادات
# --------------------------------------------------------------------------
def load_settings():
    d = dict(DEFAULT_SETTINGS)
    try:
        d.update(json.loads(SETTINGS_FILE.read_text(encoding="utf-8")))
    except Exception:
        pass
    return d


def save_settings(d):
    try:
        SETTINGS_FILE.parent.mkdir(parents=True, exist_ok=True)
        SETTINGS_FILE.write_text(json.dumps(d, ensure_ascii=False, indent=2),
                                 encoding="utf-8")
    except OSError:
        pass


def fmt_bytes(n):
    n = float(n)
    for u in ("B", "KB", "MB", "GB"):
        if n < 1024 or u == "GB":
            return f"{n:.0f} {u}" if u == "B" else f"{n:.1f} {u}"
        n /= 1024


def fmt_dur(sec):
    sec = int(sec)
    return f"{sec // 3600:02d}:{sec % 3600 // 60:02d}:{sec % 60:02d}"
