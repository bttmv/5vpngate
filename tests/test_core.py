#!/usr/bin/env python3
"""اختبارات النواة (بدون شبكة حقيقية ولا واجهة)."""
import base64, os, socket, struct, sys, tempfile, threading, time
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import vpncore as c

CFG = "client\ndev tun\nproto tcp\nremote 1.2.3.4 443\nup /bin/evil\nscript-security 2\ncipher AES-128-CBC\n<ca>\nABC\n</ca>\n"


def sample_csv():
    b = base64.b64encode(CFG.encode()).decode()
    return ("*vpn_servers\n#HostName,IP,Score,Ping,Speed,CountryLong,CountryShort,NumVpnSessions,"
            "Uptime,TotalUsers,TotalTraffic,LogType,Operator,Message,OpenVPN_ConfigData_Base64\n"
            f'h1,1.2.3.4,100,20,50000000,Japan,JP,5,777,1,1,x,op,"a,b",{b}\n*\n')


def test_parse_roundtrip():
    a = c.parse_list(sample_csv())
    assert len(a) == 1 and a[0].proto == "tcp" and a[0].port == 443 and a[0].uptime == 777
    b = c.parse_list(c.build_csv(a))
    assert b[0].config == a[0].config and b[0].speed == a[0].speed and b[0].country == "Japan"


def test_sanitize():
    out = c.sanitize_config(CFG)
    assert "evil" not in out and "script-security" not in out and "cipher AES-128-CBC" in out and "<ca>" in out


def _server(reply):
    ls = socket.socket(); ls.bind(("127.0.0.1", 0)); ls.listen(5)
    def run():
        while True:
            try:
                conn, _ = ls.accept()
            except OSError:
                return
            try:
                if reply == "ovpn":
                    hdr = conn.recv(2)
                    n = struct.unpack("!H", hdr)[0]
                    pkt = conn.recv(n)
                    assert pkt[0] >> 3 == 7
                    conn.sendall(struct.pack("!H", 14) + bytes([8 << 3]) + b"\x00" * 13)
                elif reply == "silent":
                    time.sleep(2)
            except Exception:
                pass
            finally:
                conn.close()
    threading.Thread(target=run, daemon=True).start()
    return ls


def test_probe():
    s_ok = _server("ovpn"); s_sil = _server("silent")
    mk = lambda p: c.Server(ip="127.0.0.1", proto="tcp", port=p, config="client\n")
    st, rtt = c.probe_server(mk(s_ok.getsockname()[1]), 2)
    assert st == "ovpn" and rtt >= 0, st
    st, _ = c.probe_server(mk(s_sil.getsockname()[1]), 0.5)
    assert st == "tcp", st
    dead = socket.socket(); dead.bind(("127.0.0.1", 0)); p = dead.getsockname()[1]; dead.close()
    assert c.probe_server(mk(p), 1)[0] == "down"
    res = c.probe_many([mk(s_ok.getsockname()[1]), mk(p)], 1)
    assert sorted(v[0] for v in res.values()) == ["down", "ovpn"]


def test_tunnel_and_site():
    s_ok = _server("silent"); p = s_ok.getsockname()[1]
    ok, rtt = c.tunnel_check(None, [("127.0.0.1", p)], 1)
    assert ok and rtt >= 0
    dead = socket.socket(); dead.bind(("127.0.0.1", 0)); dp = dead.getsockname()[1]; dead.close()
    assert c.tunnel_check(None, [("127.0.0.1", dp)], 1)[0] is False
    assert c.site_check("127.0.0.1:%d" % dp, None, 1) is False


def test_score_and_db():
    now = time.time()
    good = c.Server(ip="1.1.1.1", proto="tcp", port=443, speed=80_000_000, sessions=5, probe="ovpn", rtt=40, ok=5)
    dead = c.Server(ip="2.2.2.2", proto="udp", port=1194, speed=90_000_000, probe="down")
    failed = c.Server(ip="3.3.3.3", proto="tcp", port=443, speed=80_000_000, probe="ovpn", rtt=40, last_fail=now - 10)
    assert c.smart_score(good) > c.smart_score(dead)
    assert c.smart_score(good) > c.smart_score(failed)
    with tempfile.TemporaryDirectory() as d:
        db = c.ServerDB(Path(d) / "s.json")
        db.merge([good, dead])
        db.record(good.key, True); db.record(dead.key, False)
        db.items[good.key].fav = True
        db.save()
        db2 = c.ServerDB(Path(d) / "s.json"); db2.load()
        assert len(db2.items) == 2 and db2.items[good.key].fav and db2.items[dead.key].fail == 1
        new = c.Server(ip="1.1.1.1", proto="tcp", port=443, speed=1, config="x")
        a, u = db2.merge([new], now + 5)
        assert (a, u) == (0, 1) and db2.items[good.key].ok == 6 and db2.items[good.key].speed == 1
        db2.items[dead.key].last_seen = now - 5 * 86400
        assert db2.prune(now) == 1 and len(db2.items) == 1


def test_route_parse_and_diag():
    d = c.parse_route_get("1.1.1.1 via 10.211.1.5 dev tun0 src 10.211.1.6 uid 1000\n    cache\n")
    assert d["dev"] == "tun0" and d["via"] == "10.211.1.5" and d["src"] == "10.211.1.6"
    assert c.is_tunnel_dev("tun0") and not c.is_tunnel_dev("wlp6s0") and not c.is_tunnel_dev(None)
    dead = socket.socket(); dead.bind(("127.0.0.1", 0)); dp = dead.getsockname()[1]; dead.close()
    ok, rtt, errs = c.tunnel_check_ex(None, [("127.0.0.1", dp)], 1)
    assert ok is False and errs and "127.0.0.1:%d" % dp in errs


def test_probe_guard_and_hysteresis():
    db = c.ServerDB("/tmp/_unused.json")
    srv = [c.Server(ip=f"9.9.0.{i}", proto="tcp", port=443, config="x", probe="ovpn", rtt=30) for i in range(30)]
    db.merge(srv)
    # فشل شامل (شبكة محجوبة): لا تتغير الحالة
    ovpn, tcp, down, valid = db.apply_probes({s.key: ("down", -1.0) for s in srv})
    assert valid is False and all(s.probe == "ovpn" for s in db.all())
    # فشل جزئي: خادم جيد لا يسقط بفحص واحد، ويسقط بالثاني
    res = {s.key: ("ovpn", 20.0) for s in srv}
    res[srv[0].key] = ("down", -1.0)
    assert db.apply_probes(res)[3] is True and db.items[srv[0].key].probe == "ovpn"
    assert db.apply_probes(res)[3] is True and db.items[srv[0].key].probe == "down"
    # خادم لم يُفحص قط يُعتبر معطّلاً فوراً إن فشل
    new = c.Server(ip="8.8.0.1", proto="tcp", port=443, config="x"); db.merge([new])
    db.apply_probes({**{s.key: ("ovpn", 20.0) for s in srv}, new.key: ("down", -1.0)})
    assert db.items[new.key].probe == "down"


def test_regions():
    assert c.region_of("US") == "na" and c.region_of("de") == "eu" and c.region_of("AU") == "oc"
    assert c.region_of("SA") == "me" and c.region_of("JP") == "as" and c.region_of("ZZ") == "other"
    assert c.region_of("") == "other" and c.region_of(None) == "other"


if __name__ == "__main__":
    for name, fn in sorted(globals().items()):
        if name.startswith("test_"):
            fn(); print("ok", name)
    print("ALL PASSED")
