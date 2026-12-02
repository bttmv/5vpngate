#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
VPN Gate GUI 2.0 — اتصال ذكي لا يتوقف (Parrot OS / Debian)

- فحص حيّ للخوادم ببروتوكول OpenVPN الحقيقي + تقييم ذكي يتعلم من تاريخ النجاح/الفشل
- مراقبة مستمرة للنفق ولمواقعك المهمة، وتحويل تلقائي لأفضل خادم بديل عند أي عطل
- قاعدة بيانات دائمة تُدمج فيها القوائم (لا تضيع الخوادم القديمة الجيدة)
- جلب القائمة من مصادر متعددة (مرآة GitHub، بروكسي، عبر النفق نفسه)
- أيقونة في شريط النظام، إشعارات، إحصاءات حية، تشغيل تلقائي مع النظام
"""
import argparse
import os
import re
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from PyQt5.QtCore import Qt, QObject, QProcess, QThread, QTimer, pyqtSignal
from PyQt5.QtGui import QIcon
from PyQt5.QtWidgets import (
    QAbstractItemView, QApplication, QCheckBox, QComboBox, QDialog,
    QDialogButtonBox, QFileDialog, QFormLayout, QHBoxLayout, QHeaderView,
    QLabel, QLineEdit, QMainWindow, QMenu, QMessageBox, QPlainTextEdit,
    QPushButton, QSpinBox, QStyle, QSystemTrayIcon, QTableWidget,
    QTableWidgetItem, QVBoxLayout, QWidget,
)

import vpncore as core
from vpncore import Server

VERSION = "2.0.3"


# --------------------------------------------------------------------------
# خيوط العمل
# --------------------------------------------------------------------------
class FetchThread(QThread):
    done = pyqtSignal(list, list)
    failed = pyqtSignal(list)

    def __init__(self, urls, proxy):
        super().__init__()
        self.urls, self.proxy = urls, proxy

    def run(self):
        servers, report = [], []
        for u in self.urls:
            try:
                got = core.parse_list(core.fetch_text(u, self.proxy))
                if got:
                    servers += got
                    report.append(f"✔ {u} → {len(got)} خادم")
                else:
                    report.append(f"✖ {u}: القائمة فارغة")
            except Exception as e:
                report.append(f"✖ {u}: {core.explain_error(e)}")
        if servers:
            self.done.emit(servers, report)
        else:
            self.failed.emit(report)


class ScanThread(QThread):
    progress = pyqtSignal(int, int)
    done = pyqtSignal(dict)

    def __init__(self, servers, iface=None):
        super().__init__()
        self.servers, self.iface = servers, iface

    def run(self):
        res = core.probe_many(self.servers, timeout=4.0, workers=48, iface=self.iface,
                              progress=lambda d, t: self.progress.emit(d, t))
        self.done.emit(res)


class HealthThread(QThread):
    done = pyqtSignal(dict)

    def __init__(self, iface, sites, alive0=True, nm_name=None, timeout=5.0):
        super().__init__()
        self.iface, self.sites, self.alive0, self.nm_name = iface, sites, alive0, nm_name
        self.timeout = timeout

    def run(self):
        d = {"alive": self.alive0, "iface_ok": True, "ok": False, "rtt": -1.0,
             "sites": {}, "errors": {}, "route": None, "iface": self.iface}
        if self.nm_name:
            d["alive"] = core.nm_active(self.nm_name)
        r = core.route_get()
        d["route"] = r
        via_tun = bool(r and core.is_tunnel_dev(r.get("dev")))
        if via_tun:
            d["iface"] = r["dev"]
        probe_if = None if via_tun else self.iface      # عبر النفق مباشرةً كما يراه متصفحك
        dev = d["iface"]
        if dev and not Path(f"/sys/class/net/{dev}").exists():
            d["iface_ok"] = False
        if d["alive"] and d["iface_ok"]:
            d["ok"], d["rtt"], d["errors"] = core.tunnel_check_ex(probe_if, timeout=self.timeout)
            if d["ok"] and self.sites:
                with ThreadPoolExecutor(max_workers=len(self.sites)) as ex:
                    futs = {s: ex.submit(core.site_check, s, probe_if) for s in self.sites}
                    d["sites"] = {s: f.result() for s, f in futs.items()}
        self.done.emit(d)


class ExitIPThread(QThread):
    done = pyqtSignal(str)

    def run(self):
        for u in ("https://api.ipify.org", "https://icanhazip.com", "https://ifconfig.me/ip"):
            try:
                t = core.fetch_text(u, timeout=8).strip()
                if re.fullmatch(r"[0-9a-fA-F:.]{3,45}", t):
                    self.done.emit(t)
                    return
            except Exception:
                pass
        self.done.emit("")


# --------------------------------------------------------------------------
# طرق الاتصال
# --------------------------------------------------------------------------
def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class NMStartThread(QThread):
    log = pyqtSignal(str)
    ok = pyqtSignal()
    fail = pyqtSignal(str)

    def __init__(self, name, path):
        super().__init__()
        self.name, self.path = name, path

    @staticmethod
    def sh(args, timeout=120):
        r = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
        return r.returncode, (r.stdout + r.stderr).strip()

    def run(self):
        n = self.name
        try:
            # اتصالات vpngate_ نشطة أخرى (يدوية/قديمة) تتعارض معها المسارات: نفكّها
            rc, out = self.sh(["nmcli", "-t", "-f", "NAME,TYPE", "connection", "show", "--active"], 15)
            for line in out.splitlines():
                other, _, typ = line.rpartition(":")
                if typ == "vpn" and other.startswith("vpngate_") and other != n:
                    self.log.emit(f"فكّ اتصال سابق متعارض: {other}")
                    self.sh(["nmcli", "connection", "down", other], 30)
            self.sh(["nmcli", "connection", "delete", n], 20)
            rc, out = self.sh(["nmcli", "connection", "import", "type", "openvpn",
                               "file", self.path], 30)
            self.log.emit(out)
            if rc != 0:
                self.fail.emit("فشل استيراد الإعداد (network-manager-openvpn مثبّت؟).")
                return
            rc, _ = self.sh(["nmcli", "connection", "modify", n, "+vpn.data",
                             f"data-ciphers-fallback=AES-128-CBC,data-ciphers={core.CIPHERS}"], 20)
            if rc != 0:
                self.log.emit("(تعذّر ضبط data-ciphers، سنكمل بالافتراضي)")
            self.sh(["nmcli", "connection", "modify", n, "connection.autoconnect", "no"], 20)
            rc, out = self.sh(["nmcli", "--wait", "60", "connection", "up", n], 90)
            self.log.emit(out)
            if rc == 0:
                self.ok.emit()
            else:
                self.fail.emit("فشل الاتصال بهذا الخادم.")
        except Exception as e:
            self.fail.emit(str(e))


class NMBackend(QObject):
    log = pyqtSignal(str)
    state = pyqtSignal(str)
    needs_wait = False

    def __init__(self, parent=None):
        super().__init__(parent)
        self.name = None
        self.tmp = None
        self.thread = None
        self._stopping = False

    def iface(self):
        return None

    def start(self, s):
        self._stopping = False
        self.name = f"vpngate_{s.ip}_{s.proto}_{s.port}"
        self.tmp = tempfile.mkdtemp(prefix="vpngate-")
        path = os.path.join(self.tmp, self.name + ".ovpn")
        with open(path, "w", encoding="utf-8") as f:
            f.write(core.sanitize_config(s.config))
        os.chmod(path, 0o600)
        self.state.emit("connecting")
        self.thread = NMStartThread(self.name, path)
        self.thread.log.connect(self.log)
        self.thread.ok.connect(self._ok)
        self.thread.fail.connect(self._fail)
        self.thread.start()

    def _ok(self):
        if not self._stopping:
            self.state.emit("connected")

    def _fail(self, msg):
        if self._stopping:
            return
        self.log.emit(msg)
        self._cleanup_async()
        self.state.emit("error")

    def _cleanup_async(self, wait=False):
        name, tmp = self.name, self.tmp
        self.name = self.tmp = None

        def job():
            if name:
                for args in (["nmcli", "connection", "down", name],
                             ["nmcli", "connection", "delete", name]):
                    try:
                        subprocess.run(args, capture_output=True, timeout=40)
                    except Exception:
                        pass
            if tmp:
                shutil.rmtree(tmp, ignore_errors=True)
        if wait:
            job()
        else:
            threading.Thread(target=job).start()

    def stop(self, wait=False):
        self._stopping = True
        self._cleanup_async(wait)
        self.state.emit("disconnected")


class DirectBackend(QObject):
    log = pyqtSignal(str)
    state = pyqtSignal(str)
    needs_wait = True

    def __init__(self, parent=None):
        super().__init__(parent)
        self.proc = None
        self.tmp = None
        self.mport = 0
        self.mpw = ""
        self._iface = None
        self._stopping = False

    def iface(self):
        return self._iface

    def running(self):
        return self.proc is not None and self.proc.state() == QProcess.Running

    def start(self, s):
        exe = core.find_bin("openvpn")
        if not exe:
            self.log.emit("openvpn غير مثبّت:  sudo apt install openvpn")
            self.state.emit("fatal")
            return
        self._stopping = False
        self._iface = None
        self.tmp = tempfile.mkdtemp(prefix="vpngate-")
        cfg = os.path.join(self.tmp, "server.ovpn")
        with open(cfg, "w", encoding="utf-8") as f:
            f.write(core.sanitize_config(s.config))
        os.chmod(cfg, 0o600)
        pwf = os.path.join(self.tmp, "mgmt.pw")
        self.mpw = secrets.token_hex(8)
        with open(pwf, "w") as f:
            f.write(self.mpw + "\n")
        os.chmod(pwf, 0o600)
        self.mport = free_port()

        ver = core.openvpn_version(exe)
        cipher_opt = "--data-ciphers" if ver >= (2, 5) else "--ncp-ciphers"
        args = [exe, "--config", cfg, "--auth-nocache", "--verb", "3",
                "--connect-timeout", "10", "--connect-retry-max", "1",
                "--server-poll-timeout", "8", "--ping", "5", "--ping-exit", "20",
                "--management", "127.0.0.1", str(self.mport), pwf,
                cipher_opt, core.CIPHERS]
        for helper in ("/etc/openvpn/update-systemd-resolved",
                       "/etc/openvpn/update-resolv-conf"):
            if os.path.exists(helper):
                args += ["--script-security", "2", "--up", helper, "--down", helper]
                if "systemd" in helper:
                    args += ["--down-pre"]
                break
        prog = args
        if os.geteuid() != 0:
            pk = core.find_bin("pkexec")
            if not pk:
                self.log.emit("pkexec غير موجود:  sudo apt install pkexec")
                self.state.emit("fatal")
                return
            prog = [pk] + args

        self.state.emit("connecting")
        self.proc = QProcess(self)
        self.proc.setProcessChannelMode(QProcess.MergedChannels)
        self.proc.readyRead.connect(self._read)
        self.proc.finished.connect(self._finished)
        self.proc.start(prog[0], prog[1:])

    def _read(self):
        data = bytes(self.proc.readAll()).decode("utf-8", "replace")
        for line in data.splitlines():
            self.log.emit(line)
            m = re.search(r"TUN/TAP device (\S+) opened", line)
            if m:
                self._iface = m.group(1)
            if "Initialization Sequence Completed" in line:
                self.state.emit("connected")

    def _finished(self, code, _status):
        if self.tmp:
            shutil.rmtree(self.tmp, ignore_errors=True)
            self.tmp = None
        self.proc = None
        if code in (126, 127) and not self._stopping:
            self.log.emit("أُلغي إذن الصلاحيات أو تعذّر تشغيل pkexec.")
            self.state.emit("fatal")
            return
        self.state.emit("disconnected" if (self._stopping or code == 0) else "error")

    def stop(self, wait=False):
        self._stopping = True
        if not self.proc:
            self.state.emit("disconnected")
            return
        try:
            with socket.create_connection(("127.0.0.1", self.mport), timeout=3) as c:
                c.sendall((self.mpw + "\n").encode())
                time.sleep(0.3)
                c.sendall(b"signal SIGTERM\n")
        except Exception:
            self.proc.terminate()
        if wait:
            self.proc.waitForFinished(5000)


def make_backend(cfg, parent):
    kind = core.pick_backend(cfg.get("backend", "auto"))
    return DirectBackend(parent) if kind == "direct" else NMBackend(parent)


# --------------------------------------------------------------------------
# الجلسة الذكية: اتصال + مراقبة + تحويل تلقائي لا يتوقف
# --------------------------------------------------------------------------
class Session(QObject):
    log = pyqtSignal(str)
    state = pyqtSignal(str, str)      # idle | connecting | verifying | connected | waiting | error
    connected = pyqtSignal(object)
    failover = pyqtSignal(str)
    health = pyqtSignal(dict)
    need_refresh = pyqtSignal()
    changed = pyqtSignal()

    def __init__(self, db, cfg, get_pool, parent=None):
        super().__init__(parent)
        self.db, self.cfg, self.get_pool = db, cfg, get_pool
        self.backend = None
        self.attempt = None
        self.current = None
        self.queue, self.tried = [], set()
        self.active = False
        self.phase = "idle"
        self.iface = None
        self.fail_cnt = self.site_fail = self.site_switches = 0
        self.site_block_until = 0.0
        self.failovers = 0
        self.t_connected = 0.0
        self.backoff = 0
        self.verify_n = 0
        self.initial_manual = False
        self.hth = None
        self.attempt_timer = QTimer(self)
        self.attempt_timer.setSingleShot(True)
        self.attempt_timer.timeout.connect(self._attempt_timeout)
        self.watch_timer = QTimer(self)
        self.watch_timer.timeout.connect(self._watch_tick)
        self.retry_timer = QTimer(self)
        self.retry_timer.setSingleShot(True)
        self.retry_timer.timeout.connect(self._retry)

    # ---- بدء/إيقاف
    def start(self, first=None, smart=True):
        if self.active:
            return
        self.active = True
        self.failovers = 0
        self.backoff = 0
        self.site_switches = 0
        self.tried, self.queue = set(), []
        self.initial_manual = first is not None and not smart
        if first is not None:
            self.queue.append(first)
        if smart:
            self._extend_queue()
        self._next()

    def stop(self, wait=False):
        self.active = False
        for t in (self.attempt_timer, self.watch_timer, self.retry_timer):
            t.stop()
        self._teardown_backend()
        if wait and self.hth is not None:
            self.hth.wait(3000)
        self.phase = "idle"
        self.current = self.attempt = None
        self.queue = []
        self.state.emit("idle", "غير متصل")

    # ---- الطابور
    def _extend_queue(self):
        limit = max(3, int(self.cfg.get("max_candidates", 12)))
        have = {s.key for s in self.queue}
        for s in self.get_pool():
            if len(self.queue) >= limit:
                break
            if s.key in self.tried or s.key in have:
                continue
            self.queue.append(s)
            have.add(s.key)

    def _teardown_backend(self):
        b, self.backend = self.backend, None
        if b is not None:
            try:
                b.stop(wait=b.needs_wait)
            except Exception as e:
                self.log.emit(f"stop: {e}")

    def _next(self):
        if not self.active:
            return
        self._teardown_backend()
        s = None
        while self.queue:
            c = self.queue.pop(0)
            if c.key not in self.tried:
                s = c
                break
        if s is None:
            self._exhausted()
            return
        self.tried.add(s.key)
        self.attempt = s
        self.phase = "connecting"
        self.state.emit("connecting", f"{s.country} — {s.ip}:{s.port}")
        self.log.emit(f"=== محاولة: {s.ip} ({s.country}) {s.proto.upper()}:{s.port} ===")
        b = make_backend(self.cfg, self)
        self.backend = b
        b.log.connect(self.log)
        b.state.connect(lambda st, b=b: self._on_backend(b, st))
        self.attempt_timer.start(int(self.cfg.get("connect_timeout", 80)) * 1000)
        b.start(s)

    def _exhausted(self):
        self.phase = "waiting"
        self.backoff = min(max(self.backoff * 2, 5), 60)
        self.state.emit("waiting", f"لا يوجد خادم صالح الآن — إعادة المحاولة بعد {self.backoff}ث")
        self.log.emit("نفدت الخوادم المرشّحة؛ سنحدّث القائمة ونعيد المحاولة تلقائياً.")
        self.need_refresh.emit()
        self.retry_timer.start(self.backoff * 1000)

    def _retry(self):
        if not self.active:
            return
        self.tried, self.queue = set(), []
        self._extend_queue()
        self._next()

    # ---- أحداث طريقة الاتصال
    def _on_backend(self, b, st):
        if b is not self.backend or not self.active:
            return
        if st == "connected":
            self.attempt_timer.stop()
            self.phase = "verifying"
            self.verify_n = 0
            self.iface = b.iface() or core.find_tun_iface()
            if not self.cfg.get("verify_after_connect", True):
                self.log.emit("(التحقق بعد الاتصال معطّل: نثق بحالة الاتصال)")
                self._established()
                return
            self.state.emit("verifying", "جارٍ التحقق من مرور البيانات...")
            QTimer.singleShot(800, self._verify)
        elif st == "fatal":
            self.stop()
            self.state.emit("error", "تعذّر التشغيل (صلاحيات أو أداة مفقودة)")
        elif st in ("error", "disconnected"):
            self.attempt_timer.stop()
            if self.phase == "connected":
                self._fail("انقطع الاتصال")
            else:
                self._attempt_failed("فشل الاتصال")

    def _attempt_timeout(self):
        if self.active and self.phase == "connecting":
            self._attempt_failed("انتهت مهلة الاتصال")

    def _attempt_failed(self, reason):
        s = self.attempt
        if s is not None:
            self.db.record(s.key, False)
            self.changed.emit()
        self.log.emit(f"✖ {reason}: {s.ip if s else ''}")
        if self.initial_manual:
            self.initial_manual = False
            self.stop()
            self.state.emit("error", reason)
            return
        self._next()

    # ---- التحقق بعد الاتصال
    def _verify(self):
        if not self.active or self.phase != "verifying" or self.backend is None:
            return
        if self.hth is not None:
            QTimer.singleShot(300, self._verify)
            return
        if not self.iface:
            self.iface = core.find_tun_iface()
        b = self.backend
        th = HealthThread(self.iface, [], True, None, 7.0)
        th.done.connect(lambda d, b=b: self._on_verify(b, d))
        th.finished.connect(self._hth_finished)
        self.hth = th
        th.start()

    def _on_verify(self, b, d):
        if b is not self.backend or self.phase != "verifying" or not self.active:
            return
        if d.get("ok"):
            if core.is_tunnel_dev(d.get("iface")):
                self.iface = d["iface"]
            self._established()
            return
        self.verify_n += 1
        if self.verify_n >= 4:
            self._log_diag(d)
            self._attempt_failed("لا تمرّ بيانات عبر النفق")
        else:
            QTimer.singleShot(1500, self._verify)

    def _log_diag(self, d):
        r = d.get("route") or {}
        errs = "; ".join(f"{k}: {v}" for k, v in (d.get("errors") or {}).items()) or "—"
        self.log.emit(f"تشخيص: المسار إلى 1.1.1.1 ← dev={r.get('dev')} via={r.get('via')} "
                      f"src={r.get('src')} | واجهة النفق={d.get('iface')} | الأخطاء: {errs}")
        if r and not core.is_tunnel_dev(r.get("dev")):
            self.log.emit("⚠ المسار الافتراضي لا يمرّ عبر النفق (غالباً اتصال VPN آخر نشط يتعارض). "
                          "افصل أي اتصال VPN آخر من مدير الشبكة ثم أعد المحاولة.")

    def _hth_finished(self):
        th, self.hth = self.hth, None
        if th is not None:
            th.deleteLater()

    def _established(self):
        s = self.attempt
        self.current = s
        self.phase = "connected"
        self.fail_cnt = self.site_fail = 0
        self.backoff = 0
        self.initial_manual = False
        self.db.record(s.key, True)
        self.db.save()
        self.t_connected = time.time()
        self.watch_timer.start(max(2, int(self.cfg.get("probe_interval", 4))) * 1000)
        self.state.emit("connected", f"{s.country} — {s.ip}:{s.port}")
        self.log.emit(f"✔ متصل عبر {s.ip} ({s.country})")
        self.connected.emit(s)
        self.changed.emit()

    # ---- المراقبة
    def _watch_tick(self):
        if not self.active or self.phase != "connected" or self.hth is not None:
            return
        b = self.backend
        if b is None:
            self._fail("فُقدت العملية")
            return
        sites = [x for x in (self.cfg.get("watch_sites") or []) if x.strip()]
        alive0, nm = True, None
        if isinstance(b, DirectBackend):
            alive0 = b.running()
        else:
            nm = b.name
        th = HealthThread(self.iface, sites, alive0, nm, 5.0)
        th.done.connect(lambda d, b=b: self._on_health(b, d))
        th.finished.connect(self._hth_finished)
        self.hth = th
        th.start()

    def _on_health(self, b, d):
        if b is not self.backend or self.phase != "connected" or not self.active:
            return
        ok = d["alive"] and d["iface_ok"] and d["ok"]
        self.fail_cnt = 0 if ok else self.fail_cnt + 1
        d["fail_cnt"] = self.fail_cnt
        self.health.emit(d)
        if not ok:
            why = "العملية توقفت" if not d["alive"] else "الواجهة اختفت" if not d["iface_ok"] else "لا استجابة"
            err = "; ".join(f"{k}: {v}" for k, v in (d.get("errors") or {}).items())
            self.log.emit(f"⚠ فحص النفق فشل ({why}) {self.fail_cnt}/{self.cfg.get('fail_threshold', 3)} {err}")
            if not d["alive"] or not d["iface_ok"] or self.fail_cnt >= int(self.cfg.get("fail_threshold", 3)):
                self._fail("النفق لا يستجيب")
            return
        sites = d.get("sites") or {}
        if not sites:
            return
        if any(sites.values()):
            self.site_fail = self.site_switches = 0
            return
        self.site_fail += 1
        if (self.site_fail >= 2 and self.cfg.get("failover_on_site_fail", True)
                and time.time() >= self.site_block_until):
            self.site_switches += 1
            if self.site_switches > 3:
                self.site_block_until = time.time() + 600
                self.site_switches = 0
                self.log.emit("مواقعك لا تعمل على عدة خوادم متتالية؛ ربما العطل من الموقع نفسه. "
                              "سيتوقف التبديل بسببها 10 دقائق.")
                return
            self._fail("مواقعك المهمة لا تعمل عبر هذا الخادم")

    # ---- التحويل
    def _fail(self, reason):
        if not self.active:
            return
        cur = self.current
        if cur is not None:
            self.db.record(cur.key, False)
        self.failovers += 1
        self.watch_timer.stop()
        self.phase = "connecting"
        self.current = None
        self.tried = {cur.key} if cur else set()
        self.queue = []
        self._extend_queue()
        self.failover.emit(f"{reason} — تحويل تلقائي إلى خادم بديل")
        self.db.save()
        self.changed.emit()
        self._next()


# --------------------------------------------------------------------------
# الواجهة
# --------------------------------------------------------------------------
class NumItem(QTableWidgetItem):
    def __init__(self, value, text=None):
        super().__init__(text if text is not None else str(value))
        self._v = value
        self.setTextAlignment(Qt.AlignCenter)

    def __lt__(self, other):
        if isinstance(other, NumItem):
            return self._v < other._v
        return super().__lt__(other)


COLS = ["", "الدولة", "IP", "البروتوكول", "المنفذ", "الحالة", "RTT (ms)",
        "السرعة (Mbps)", "الجلسات", "نجاح/فشل", "التقييم"]
STATUS = {"ovpn": ("✅ يعمل", 3), "tcp": ("🟡 منفذ مفتوح", 2), "": ("— لم يُفحص", 1),
          "down": ("❌ معطّل", 0)}


class SettingsDialog(QDialog):
    def __init__(self, cfg, parent=None):
        super().__init__(parent)
        self.setWindowTitle("الإعدادات")
        self.setMinimumWidth(520)
        self.cfg = cfg
        f = QFormLayout(self)
        self.sources = QPlainTextEdit("\n".join(cfg["sources"]))
        self.sources.setPlaceholderText(
            "رابط CSV في كل سطر، مثل مرآة GitHub:\n"
            "https://raw.githubusercontent.com/USER/REPO/data/servers.csv")
        self.sources.setMaximumHeight(80)
        self.sources.setLayoutDirection(Qt.LeftToRight)
        self.proxy = QLineEdit(cfg["proxy"])
        self.proxy.setPlaceholderText("http://127.0.0.1:8080  (اختياري)")
        self.sites = QPlainTextEdit("\n".join(cfg["watch_sites"]))
        self.sites.setPlaceholderText("مواقعك المهمة، واحد في كل سطر (مثل: chat.openai.com)")
        self.sites.setMaximumHeight(80)
        self.sites.setLayoutDirection(Qt.LeftToRight)
        self.backend = QComboBox()
        for label, v in (("تلقائي", "auto"), ("NetworkManager (بلا طلب كلمة مرور)", "nm"),
                         ("OpenVPN مباشر (يطلب كلمة المرور عند كل اتصال)", "direct")):
            self.backend.addItem(label, v)
        self.backend.setCurrentIndex(max(0, self.backend.findData(cfg["backend"])))
        self.interval = self._spin(2, 60, cfg["probe_interval"])
        self.thresh = self._spin(1, 10, cfg["fail_threshold"])
        self.timeout = self._spin(20, 200, cfg["connect_timeout"])
        self.c_verify = QCheckBox("تحقّق من مرور البيانات بعد الاتصال")
        self.c_verify.setChecked(cfg["verify_after_connect"])
        self.maxc = self._spin(3, 60, cfg["max_candidates"])
        self.c_site = QCheckBox("بدّل الخادم إذا توقفت مواقعي المهمة")
        self.c_site.setChecked(cfg["failover_on_site_fail"])
        self.c_notify = QCheckBox("إشعارات سطح المكتب")
        self.c_notify.setChecked(cfg["notify"])
        self.c_auto = QCheckBox("اتصال ذكي تلقائي عند فتح البرنامج")
        self.c_auto.setChecked(cfg["autoconnect_on_start"])
        self.c_boot = QCheckBox("تشغيل البرنامج مع النظام (مصغّراً)")
        self.c_boot.setChecked(cfg["autostart"])
        f.addRow("مصادر إضافية للقائمة:", self.sources)
        f.addRow("بروكسي للجلب:", self.proxy)
        f.addRow("مواقعي المهمة:", self.sites)
        f.addRow("طريقة الاتصال:", self.backend)
        f.addRow("فحص النفق كل (ثانية):", self.interval)
        f.addRow("فحوصات فاشلة قبل التحويل:", self.thresh)
        f.addRow("مهلة محاولة الاتصال (ثانية):", self.timeout)
        f.addRow("عدد الخوادم المرشّحة:", self.maxc)
        for c in (self.c_verify, self.c_site, self.c_notify, self.c_auto, self.c_boot):
            f.addRow(c)
        bb = QDialogButtonBox(QDialogButtonBox.Ok | QDialogButtonBox.Cancel)
        bb.accepted.connect(self.accept)
        bb.rejected.connect(self.reject)
        f.addRow(bb)

    @staticmethod
    def _spin(lo, hi, v):
        s = QSpinBox()
        s.setRange(lo, hi)
        s.setValue(int(v))
        return s

    @staticmethod
    def _lines(box):
        return [l.strip() for l in box.toPlainText().splitlines() if l.strip()]

    def values(self):
        d = dict(self.cfg)
        d.update(sources=self._lines(self.sources), proxy=self.proxy.text().strip(),
                 watch_sites=self._lines(self.sites), backend=self.backend.currentData(),
                 probe_interval=self.interval.value(), fail_threshold=self.thresh.value(),
                 connect_timeout=self.timeout.value(), verify_after_connect=self.c_verify.isChecked(),
                 max_candidates=self.maxc.value(),
                 failover_on_site_fail=self.c_site.isChecked(), notify=self.c_notify.isChecked(),
                 autoconnect_on_start=self.c_auto.isChecked(), autostart=self.c_boot.isChecked())
        return d


class MainWindow(QMainWindow):
    def __init__(self, auto=False, minimized=False):
        super().__init__()
        self.setWindowTitle(f"VPN Gate GUI {VERSION} — اتصال ذكي لا يتوقف")
        self.setWindowIcon(QIcon.fromTheme("network-vpn"))
        self.resize(1180, 760)
        self.cfg = core.load_settings()
        self.db = core.ServerDB()
        self.db.load()
        if not self.db.items:
            if self.db.import_legacy():
                self.db.save()
        self._seed_n = 0
        seed = Path(__file__).resolve().parent / "seed_servers.csv"
        if seed.exists() and not any(s.alive for s in self.db.all()):
            self._seed_n = self.db.import_legacy(seed)
            if self._seed_n:
                self.db.save()
        self.view = []
        self.fetcher = self.scanner = self.exit_thread = None
        self._quitting = False
        self._last_io = None
        self.session = Session(self.db, self.cfg, self.pool, self)

        self._build_ui()
        self._build_tray()
        self._wire()
        self.populate()
        if self._seed_n:
            self.log(f"تم تحميل قائمة احتياطية مضمّنة مع البرنامج ({self._seed_n} خادم).")

        self.stats_timer = QTimer(self)
        self.stats_timer.timeout.connect(self._tick)
        self.stats_timer.start(1000)
        self.maint_timer = QTimer(self)               # صيانة دورية: تحديث + فحص الاحتياطيين
        self.maint_timer.timeout.connect(self._maintenance)
        self.maint_timer.start(10 * 60 * 1000)

        if minimized and self.tray:
            self.hide()
        else:
            self.show()
        QTimer.singleShot(400, self.refresh)
        if auto or self.cfg["autoconnect_on_start"]:
            QTimer.singleShot(1500, self.smart_connect)

    # ---- بناء الواجهة
    def _build_ui(self):
        root = QWidget()
        self.setCentralWidget(root)
        v = QVBoxLayout(root)

        top = QHBoxLayout()
        self.btn_refresh = QPushButton("⟳ تحديث + فحص")
        self.btn_scan = QPushButton("🔍 فحص فقط")
        self.btn_import = QPushButton("📂 استيراد")
        self.btn_export = QPushButton("💾 حفظ CSV")
        self.btn_settings = QPushButton("⚙ الإعدادات")
        top.addWidget(self.btn_refresh)
        top.addWidget(self.btn_scan)
        top.addWidget(self.btn_import)
        top.addWidget(self.btn_export)
        top.addWidget(self.btn_settings)
        top.addStretch(1)
        v.addLayout(top)

        flt = QHBoxLayout()
        self.chk_tcp = QCheckBox("TCP 443 فقط")
        self.chk_tcp.setChecked(self.cfg["tcp443_only"])
        self.chk_alive = QCheckBox("الحيّ فقط")
        self.chk_alive.setChecked(self.cfg["alive_only"])
        self.cmb_region = QComboBox()
        for key, label in core.REGION_LABELS:
            self.cmb_region.addItem(label, key)
        self.cmb_country = QComboBox()
        self.cmb_country.addItem("كل الدول", "")
        self.edt_search = QLineEdit()
        self.edt_search.setPlaceholderText("بحث (IP / دولة)...")
        for w in (self.chk_tcp, self.chk_alive, self.cmb_region, self.cmb_country, self.edt_search):
            flt.addWidget(w)
        flt.setStretchFactor(self.edt_search, 1)
        v.addLayout(flt)

        self.table = QTableWidget(0, len(COLS))
        self.table.setHorizontalHeaderLabels(COLS)
        self.table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SingleSelection)
        self.table.verticalHeader().setVisible(False)
        hh = self.table.horizontalHeader()
        hh.setSectionResizeMode(QHeaderView.Stretch)
        hh.setSectionResizeMode(0, QHeaderView.ResizeToContents)
        self.table.setSortingEnabled(True)
        self.table.setContextMenuPolicy(Qt.CustomContextMenu)
        v.addWidget(self.table, 1)

        bot = QHBoxLayout()
        self.btn_smart = QPushButton("⚡ اتصال ذكي (موصى به)")
        self.btn_smart.setStyleSheet("font-weight:bold;padding:6px 14px;")
        self.btn_connect = QPushButton("🔌 اتصال بالمحدد")
        self.btn_disc = QPushButton("⏹ قطع")
        self.btn_disc.setEnabled(False)
        self.cmb_backend = QComboBox()
        self.cmb_backend.addItem("NetworkManager (موصى به)", "nm")
        self.cmb_backend.addItem("OpenVPN مباشر", "direct")
        self.cmb_backend.addItem("تلقائي", "auto")
        self.cmb_backend.setCurrentIndex(max(0, self.cmb_backend.findData(self.cfg["backend"])))
        self.lbl = QLabel("غير متصل")
        self.lbl.setStyleSheet("font-weight:bold;")
        bot.addWidget(self.btn_smart)
        bot.addWidget(self.btn_connect)
        bot.addWidget(self.btn_disc)
        bot.addWidget(self.cmb_backend)
        bot.addWidget(self.lbl, 1)
        v.addLayout(bot)

        info = QHBoxLayout()
        self.lbl_ip = QLabel("")
        self.lbl_health = QLabel("")
        self.lbl_stats = QLabel("")
        for w in (self.lbl_ip, self.lbl_health, self.lbl_stats):
            info.addWidget(w, 1)
        v.addLayout(info)

        self.logbox = QPlainTextEdit()
        self.logbox.setReadOnly(True)
        self.logbox.setMaximumHeight(150)
        self.logbox.setLayoutDirection(Qt.LeftToRight)
        v.addWidget(self.logbox)

    def _build_tray(self):
        self.tray = None
        if not QSystemTrayIcon.isSystemTrayAvailable():
            return
        icon = QIcon.fromTheme("network-vpn")
        if icon.isNull():
            icon = self.style().standardIcon(QStyle.SP_ComputerIcon)
        self.tray = QSystemTrayIcon(icon, self)
        m = QMenu()
        m.addAction("إظهار/إخفاء", self._toggle_window)
        m.addAction("⚡ اتصال ذكي", self._smart_clicked)
        m.addAction("⏹ قطع", self.disconnect)
        m.addSeparator()
        m.addAction("خروج", self._quit_from_tray)
        self.tray.setContextMenu(m)
        self.tray.activated.connect(lambda r: self._toggle_window() if r == QSystemTrayIcon.Trigger else None)
        self.tray.setToolTip("VPN Gate GUI")
        self.tray.show()

    def _wire(self):
        self.btn_refresh.clicked.connect(lambda: self.refresh(True))
        self.btn_scan.clicked.connect(lambda: self.scan())
        self.btn_import.clicked.connect(self.import_csv)
        self.btn_export.clicked.connect(self.export_csv)
        self.btn_settings.clicked.connect(self.open_settings)
        self.chk_tcp.toggled.connect(self._filters_changed)
        self.chk_alive.toggled.connect(self._filters_changed)
        self.cmb_region.currentIndexChanged.connect(lambda *_: self.populate())
        self.cmb_country.currentIndexChanged.connect(lambda *_: self.populate())
        self.edt_search.textChanged.connect(lambda *_: self.populate())
        self.btn_smart.clicked.connect(self._smart_clicked)
        self.btn_connect.clicked.connect(self.connect_selected)
        self.btn_disc.clicked.connect(self.disconnect)
        self.cmb_backend.currentIndexChanged.connect(self._backend_changed)
        self.table.doubleClicked.connect(lambda *_: self.connect_selected())
        self.table.customContextMenuRequested.connect(self.on_menu)
        s = self.session
        s.log.connect(self.log)
        s.state.connect(self.on_state)
        s.connected.connect(self.on_connected)
        s.failover.connect(self.on_failover)
        s.health.connect(self.on_health)
        s.need_refresh.connect(lambda: self.refresh(True))
        s.changed.connect(self.populate)

    # ---- أدوات
    def log(self, text):
        if text:
            self.logbox.appendPlainText(text)

    def notify(self, title, msg):
        if self.tray and self.cfg.get("notify", True):
            self.tray.showMessage(title, msg, QSystemTrayIcon.Information, 5000)

    def _toggle_window(self):
        if self.isVisible():
            self.hide()
        else:
            self.show()
            self.raise_()
            self.activateWindow()

    def _backend_changed(self, *_):
        self.cfg["backend"] = self.cmb_backend.currentData()
        core.save_settings(self.cfg)

    def _filters_changed(self, *_):
        self.cfg["tcp443_only"] = self.chk_tcp.isChecked()
        self.cfg["alive_only"] = self.chk_alive.isChecked()
        core.save_settings(self.cfg)
        self.populate()

    # ---- مجموعة المرشّحين للاتصال الذكي
    def pool(self):
        now = time.time()
        allc = [s for s in self.db.all() if not s.ban]
        cand = [s for s in allc if s.alive is not False]
        if not cand:                 # الفحص يقول الكل معطّل: لا نثق به كلياً، نجرّب الكل
            cand = allc
        cc, rg = self.cmb_country.currentData(), self.cmb_region.currentData()
        if cc:
            cand = [s for s in cand if s.cc == cc]
        elif rg:
            cand = [s for s in cand if core.region_of(s.cc) == rg]
        if self.chk_tcp.isChecked():
            t = [s for s in cand if s.proto == "tcp" and s.port == 443]
            cand = t or cand
        return sorted(cand, key=lambda s: -core.smart_score(s, now))

    # ---- الجدول
    def populate(self, *_):
        sel = self._selected_key()
        self._fill_countries()
        cc, rg = self.cmb_country.currentData(), self.cmb_region.currentData()
        q = self.edt_search.text().strip().lower()
        only443, alive = self.chk_tcp.isChecked(), self.chk_alive.isChecked()
        any_alive = any(s.alive for s in self.db.all())
        relaxed = alive and not any_alive and bool(self.db.items)
        alive = alive and any_alive
        now = time.time()
        base = [
            s for s in self.db.all()
            if (not alive or s.alive is not False)
            and (not cc or s.cc == cc)
            and (not rg or core.region_of(s.cc) == rg)
            and (not q or q in s.ip.lower() or q in s.country.lower() or q in s.host.lower())
        ]
        self.view = [s for s in base if not only443 or (s.proto == "tcp" and s.port == 443)]
        hidden = len(base) - len(self.view)
        t = self.table
        t.setSortingEnabled(False)
        t.setRowCount(len(self.view))
        for r, s in enumerate(self.view):
            mark = QTableWidgetItem("⭐" if s.fav else "⛔" if s.ban else "")
            mark.setData(Qt.UserRole, r)
            mark.setTextAlignment(Qt.AlignCenter)
            t.setItem(r, 0, mark)
            t.setItem(r, 1, QTableWidgetItem(f"{s.country} ({s.cc})"))
            for c, val in ((2, s.ip), (3, s.proto.upper())):
                it = QTableWidgetItem(val)
                it.setTextAlignment(Qt.AlignCenter)
                t.setItem(r, c, it)
            t.setItem(r, 4, NumItem(s.port))
            txt, rank = STATUS.get(s.probe, STATUS[""])
            t.setItem(r, 5, NumItem(rank, txt))
            t.setItem(r, 6, NumItem(s.rtt, f"{s.rtt:.0f}" if s.rtt >= 0 else "—"))
            t.setItem(r, 7, NumItem(s.speed, f"{s.speed / 1e6:.1f}"))
            t.setItem(r, 8, NumItem(s.sessions))
            t.setItem(r, 9, NumItem(s.ok - s.fail, f"{s.ok}/{s.ok + s.fail}"))
            sc = core.smart_score(s, now)
            t.setItem(r, 10, NumItem(sc, f"{sc:.0f}"))
        t.setSortingEnabled(True)
        t.sortItems(10, Qt.DescendingOrder)
        self._select_key(sel)
        n_alive = sum(1 for s in self.db.all() if s.alive)
        self.statusBar().showMessage(
            f"المعروض {len(self.view)} من {len(self.db.items)} — الحيّة المؤكدة: {n_alive}"
            + ("  (لا خوادم مؤكدة الآن، أعرض الكل)" if relaxed else "")
            + (f"  — «TCP 443 فقط» يخفي {hidden} خادماً بمنفذ آخر" if hidden else ""))

    def _fill_countries(self):
        rg = self.cmb_region.currentData()
        counts, names = {}, {}
        for s in self.db.all():
            if rg and core.region_of(s.cc) != rg:
                continue
            counts[s.cc] = counts.get(s.cc, 0) + 1
            names[s.cc] = s.country
        if (rg, counts) == getattr(self, "_cc_state", None):
            return
        self._cc_state = (rg, counts)
        cur = self.cmb_country.currentData()
        self.cmb_country.blockSignals(True)
        self.cmb_country.clear()
        self.cmb_country.addItem("كل الدول", "")
        for cc in sorted(names, key=lambda k: names[k]):
            self.cmb_country.addItem(f"{names[cc]} ({cc}) — {counts[cc]}", cc)
        self.cmb_country.setCurrentIndex(max(0, self.cmb_country.findData(cur)))
        self.cmb_country.blockSignals(False)

    def _server_at(self, row):
        it = self.table.item(row, 0)
        return self.view[it.data(Qt.UserRole)] if it is not None else None

    def selected_server(self):
        rows = self.table.selectionModel().selectedRows()
        return self._server_at(rows[0].row()) if rows else None

    def _selected_key(self):
        s = self.selected_server() if self.table.rowCount() else None
        return s.key if s else None

    def _select_key(self, key):
        if not key:
            return
        for r in range(self.table.rowCount()):
            s = self._server_at(r)
            if s and s.key == key:
                self.table.selectRow(r)
                return

    def on_menu(self, pos):
        row = self.table.rowAt(pos.y())
        s = self._server_at(row) if row >= 0 else None
        if not s:
            return
        m = QMenu(self)
        a_conn = m.addAction("🔌 اتصال بهذا الخادم")
        a_fav = m.addAction("إلغاء التفضيل" if s.fav else "⭐ تفضيل")
        a_ban = m.addAction("السماح به" if s.ban else "⛔ تجاهل هذا الخادم")
        a_cp = m.addAction("نسخ IP")
        act = m.exec_(self.table.viewport().mapToGlobal(pos))
        if act == a_conn:
            self.table.selectRow(row)
            self.connect_selected()
        elif act == a_fav:
            s.fav, s.ban = not s.fav, False
        elif act == a_ban:
            s.ban, s.fav = not s.ban, False
        elif act == a_cp:
            QApplication.clipboard().setText(s.ip)
        if act in (a_fav, a_ban):
            self.db.save()
            self.populate()

    # ---- الجلب والفحص
    def _sources(self):
        urls = list(self.cfg["sources"])
        urls += [m for m in core.DEFAULT_MIRRORS if m not in urls]
        return urls + core.API_URLS

    def refresh(self, then_scan=True):
        if self.fetcher is not None and self.fetcher.isRunning():
            return
        self.btn_refresh.setEnabled(False)
        self.statusBar().showMessage("جارٍ جلب القوائم من كل المصادر...")
        th = FetchThread(self._sources(), self.cfg["proxy"])
        th.done.connect(lambda srv, rep: self._fetched(srv, rep, then_scan))
        th.failed.connect(self._fetch_failed)
        th.finished.connect(lambda: self.btn_refresh.setEnabled(True))
        self.fetcher = th
        th.start()

    def _fetched(self, servers, report, then_scan):
        added, updated = self.db.merge(servers)
        gone = self.db.prune()
        self.db.save()
        for line in report:
            self.log(line)
        self.log(f"دمج القائمة: +{added} جديد، {updated} محدَّث، {gone} قديم حُذف.")
        self.populate()
        if then_scan:
            self.scan()

    def _fetch_failed(self, report):
        for line in report:
            self.log(line)
        self.statusBar().showMessage(
            f"تعذّر جلب القائمة (حجب؟) — أعمل بالقائمة المخزّنة ({len(self.db.items)} خادم)")
        self.log("تعذّر الجلب من كل المصادر. يمكنك الاتصال الآن بالخوادم المخزّنة (اتصال ذكي)؛ "
                 "وبعد الاتصال يُجلب التحديث تلقائياً عبر النفق.")
        if self.db.items:
            self.scan()

    def scan(self, top=None):
        if self.scanner is not None and self.scanner.isRunning():
            return
        servers = self.db.all()
        if top:
            servers = sorted(servers, key=lambda s: -core.smart_score(s))[:top]
        elif len(servers) > 700:
            servers = sorted(servers, key=lambda s: -core.smart_score(s))[:700]
        if not servers:
            return
        iface = core.physical_iface() if self.session.phase == "connected" else None
        th = ScanThread(servers, iface)
        th.progress.connect(lambda d, t: self.statusBar().showMessage(f"فحص الخوادم... {d}/{t}"))
        th.done.connect(self._scanned)
        self.scanner = th
        th.start()

    def _scanned(self, res):
        ok, tcp, down, valid = self.db.apply_probes(res)
        self.db.save()
        self.log(f"نتيجة الفحص: ✅ {ok} يردّ ببروتوكول OpenVPN، 🟡 {tcp} منفذ مفتوح، ❌ {down} لا يستجيب.")
        if not valid:
            self.log("⚠ شبه كل الخوادم لا تستجيب لفحصي؛ هذا يدلّ على حجب/انقطاع في الشبكة الحالية "
                     "لا على موت الخوادم، لذلك لم أغيّر حالتها. جرّب «اتصال ذكي» مباشرة.")
        self.populate()

    def _maintenance(self):
        if self.session.phase == "connected":
            self.refresh(False)          # يمرّ عبر النفق، فيتجاوز حجب الموقع
            self.scan(top=40)            # يُفحص الاحتياطيون عبر الواجهة الأصلية
        elif not self.session.active:
            self.refresh(True)

    # ---- استيراد/تصدير
    def import_csv(self):
        p, _ = QFileDialog.getOpenFileName(self, "اختر ملف CSV", str(Path.home()),
                                           "CSV (*.csv *.txt);;الكل (*)")
        if not p:
            return
        try:
            servers = core.parse_list(Path(p).read_text(encoding="utf-8", errors="replace"))
        except Exception as e:
            QMessageBox.warning(self, "خطأ", str(e))
            return
        if not servers:
            QMessageBox.warning(self, "خطأ", "لم أجد خوادم صالحة في الملف.")
            return
        a, u = self.db.merge(servers)
        self.db.save()
        self.log(f"تم استيراد {len(servers)} خادم (+{a} جديد).")
        self.populate()
        self.scan()

    def export_csv(self):
        if not self.db.items:
            QMessageBox.information(self, "تنبيه", "لا توجد خوادم لحفظها بعد.")
            return
        default = str(Path.home() / f"vpngate-servers-{time.strftime('%Y%m%d-%H%M')}.csv")
        p, _ = QFileDialog.getSaveFileName(self, "حفظ القائمة", default, "CSV (*.csv)")
        if not p:
            return
        if not p.lower().endswith(".csv"):
            p += ".csv"
        try:
            Path(p).write_text(core.build_csv(self.db.all()), encoding="utf-8")
        except Exception as e:
            QMessageBox.warning(self, "خطأ", str(e))
            return
        self.log(f"تم حفظ {len(self.db.items)} خادم في: {p}")

    # ---- الإعدادات
    def open_settings(self):
        dlg = SettingsDialog(self.cfg, self)
        if dlg.exec_() == QDialog.Accepted:
            self.cfg.clear()
            self.cfg.update(dlg.values())
            core.save_settings(self.cfg)
            self.cmb_backend.blockSignals(True)
            self.cmb_backend.setCurrentIndex(max(0, self.cmb_backend.findData(self.cfg["backend"])))
            self.cmb_backend.blockSignals(False)
            exe = shutil.which("vpngate-gui") or f"python3 {Path(__file__).resolve()}"
            core.set_autostart(self.cfg["autostart"], exe)
            self.log("تم حفظ الإعدادات.")

    # ---- الاتصال
    def _precheck(self):
        kind = core.pick_backend(self.cfg["backend"])
        if kind is None:
            QMessageBox.warning(
                self, "أدوات ناقصة",
                "ثبّت إحدى الطريقتين:\n\nsudo apt install network-manager-openvpn "
                "network-manager-openvpn-gnome\nأو\nsudo apt install openvpn pkexec")
            return False
        if kind == "direct":
            self.log("ملاحظة: وضع OpenVPN المباشر يطلب كلمة المرور عند كل تحويل تلقائي؛ "
                     "وضع NetworkManager أنسب للعمل المستمر.")
        return True

    def _smart_clicked(self, *_):
        self.smart_connect(True)

    def smart_connect(self, interactive=False):
        if self.session.active or not self._precheck():
            return
        if interactive and not self.pool():
            QMessageBox.information(
                self, "لا توجد خوادم مطابقة",
                "لا توجد حالياً خوادم للدولة/المنطقة المختارة.\n\n"
                "VPN Gate شبكة متطوعين أغلبها في اليابان وكوريا، وخوادم الدول الأخرى "
                "تظهر وتختفي. اختر «كل المناطق»، أو ألغِ «TCP 443 فقط»، أو حدّث القائمة لاحقاً.")
            return
        self.session.start(first=None, smart=True)

    def connect_selected(self):
        if self.session.active or not self._precheck():
            return
        s = self.selected_server()
        if not s:
            QMessageBox.information(self, "تنبيه", "اختر خادماً من القائمة أولاً.")
            return
        self.session.start(first=s, smart=False)

    def disconnect(self):
        if self.session.active:
            self.session.stop()

    def on_state(self, st, text):
        busy = st in ("connecting", "verifying", "waiting", "connected")
        self.btn_smart.setEnabled(not busy)
        self.btn_connect.setEnabled(not busy)
        self.btn_disc.setEnabled(busy)
        self.cmb_backend.setEnabled(not busy)
        style = {"connected": "color:#1fa83a;", "error": "color:#c0392b;",
                 "idle": "", "waiting": "color:#d9a400;"}.get(st, "color:#d9a400;")
        icon = {"connected": "✅ متصل", "connecting": "⏳ جارٍ الاتصال", "verifying": "🔎 تحقق",
                "waiting": "⌛ انتظار", "error": "❌ فشل", "idle": "⚪"}.get(st, st)
        self.lbl.setText(f"{icon} — {text}" if text else icon)
        self.lbl.setStyleSheet("font-weight:bold;" + style)
        if self.tray:
            self.tray.setToolTip(f"VPN Gate GUI — {icon} {text}")
        if st in ("idle", "error"):
            self.lbl_ip.setText("")
            self.lbl_health.setText("")
            self.lbl_stats.setText("")
            self._last_io = None

    def on_connected(self, s):
        self.notify("تم الاتصال", f"{s.country} — {s.ip}")
        self.lbl_ip.setText("🌍 IP الخروج: ...")
        th = ExitIPThread()
        th.done.connect(lambda ip, s=s: self.lbl_ip.setText(
            f"🌍 IP الخروج: {ip} ({s.country})" if ip else "🌍 تعذّر معرفة IP الخروج"))
        self.exit_thread = th
        th.start()
        self.scan(top=40)    # جهّز الاحتياطيين فوراً

    def on_failover(self, msg):
        self.log("🔁 " + msg)
        self.notify("تحويل تلقائي", msg)

    def on_health(self, d):
        txt = f"RTT {d['rtt']:.0f}ms" if d["ok"] else f"⚠ فحص فاشل ({d.get('fail_cnt', 0)})"
        if d["sites"]:
            good = sum(1 for v in d["sites"].values() if v)
            txt += f" — مواقعي: {good}/{len(d['sites'])}"
        self.lbl_health.setText("🩺 " + txt)

    def _tick(self):
        s = self.session
        if s.phase != "connected" or not s.iface:
            return
        base = Path(f"/sys/class/net/{s.iface}/statistics")
        try:
            rx = int((base / "rx_bytes").read_text())
            tx = int((base / "tx_bytes").read_text())
        except Exception:
            return
        now = time.time()
        rate = ""
        if self._last_io:
            dt = max(now - self._last_io[0], 0.001)
            rate = f"⬇ {core.fmt_bytes((rx - self._last_io[1]) / dt)}/s  ⬆ {core.fmt_bytes((tx - self._last_io[2]) / dt)}/s — "
        self._last_io = (now, rx, tx)
        self.lbl_stats.setText(
            f"⏱ {core.fmt_dur(now - s.t_connected)} — {rate}الإجمالي ⬇ {core.fmt_bytes(rx)} ⬆ {core.fmt_bytes(tx)} "
            f"— تحويلات: {s.failovers}")

    # ---- الإغلاق
    def _quit_from_tray(self):
        self._quitting = True
        self.close()

    def closeEvent(self, e):
        if self.session.active and self.tray and not self._quitting:
            e.ignore()
            self.hide()
            self.notify("يعمل في الخلفية", "الاتصال مستمر. للخروج استخدم أيقونة الشريط ▸ خروج.")
            return
        self.session.stop(wait=True)
        self.db.save()
        e.accept()
        QApplication.quit()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--auto", action="store_true", help="اتصال ذكي تلقائي عند البدء")
    ap.add_argument("--minimized", action="store_true", help="ابدأ مصغّراً في الشريط")
    args, qt_args = ap.parse_known_args()
    app = QApplication([sys.argv[0]] + qt_args)
    app.setQuitOnLastWindowClosed(False)
    app.setLayoutDirection(Qt.RightToLeft)
    w = MainWindow(auto=args.auto, minimized=args.minimized)
    sys.exit(app.exec_())


if __name__ == "__main__":
    main()
