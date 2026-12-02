#!/usr/bin/env python3
"""يجلب قائمة VPN Gate ويفحصها ببروتوكول OpenVPN ويحفظ الحيّ فقط (يُشغَّل في GitHub Actions)."""
import json
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import vpncore as c  # noqa: E402


def main():
    out = Path(sys.argv[1] if len(sys.argv) > 1 else "out")
    out.mkdir(parents=True, exist_ok=True)
    servers = []
    for u in c.API_URLS:
        try:
            servers = c.parse_list(c.fetch_text(u))
        except Exception as e:
            print(f"fetch failed {u}: {c.explain_error(e)}")
        if servers:
            break
    if not servers:
        sys.exit("no servers fetched; keeping previous data")
    res = c.probe_many(servers, timeout=4.0, workers=64)
    alive = []
    for s in servers:
        s.probe, s.rtt = res.get(s.key, ("down", -1.0))
        if s.probe in ("ovpn", "tcp"):
            alive.append(s)
    if not alive:
        sys.exit("no alive servers; keeping previous data")
    alive.sort(key=lambda s: -c.smart_score(s))
    # تنوّع الدول: نضمن أفضل 15 خادماً من كل دولة قبل ملء الباقي بالأعلى تقييماً
    per, picked, rest = {}, [], []
    for s in alive:
        if per.get(s.cc, 0) < 15:
            picked.append(s)
            per[s.cc] = per.get(s.cc, 0) + 1
        else:
            rest.append(s)
    alive = (picked + rest)[:500]
    (out / "servers.csv").write_text(c.build_csv(alive), encoding="utf-8")
    (out / "meta.json").write_text(json.dumps({
        "updated": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "fetched": len(servers), "alive": len(alive),
        "openvpn_verified": sum(1 for s in alive if s.probe == "ovpn"),
        "countries": len({s.cc for s in alive}),
    }, indent=2), encoding="utf-8")
    print(f"fetched={len(servers)} alive={len(alive)}")


if __name__ == "__main__":
    main()
