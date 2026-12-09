"""Summarise run-4 mitmproxy flows (victim 10.66.0.10): x0.at downloads and C2 cadence."""
import json, sys, collections
rows = [json.loads(l) for l in open(sys.argv[1], encoding="utf8") if l.strip()]
req = [r for r in rows if r.get("kind") == "request" and r.get("client") == "10.66.0.10"]
ua = lambda r: (r.get("headers") or {}).get("User-Agent") or (r.get("headers") or {}).get("user-agent") or ""
x0 = [r for r in req if r.get("host_header") == "x0.at"]
c2 = [r for r in req if "Chrome/42" in ua(r)]
print("requests", len(req), "x0.at", len(x0), "c2", len(c2))
for r in x0: print("x0", r["ts"], r["method"], r["path"], ua(r)[:60])
if c2:
    print("c2 first", c2[0]["ts"], "last", c2[-1]["ts"], collections.Counter(r["method"] for r in c2))
    names = collections.Counter(((r.get("path") or "").split("?")[1].split("=")[0] if "?" in (r.get("path") or "") else None) for r in c2 if r["method"] == "GET")
    print("GET param names", names.most_common(6))
    prev = None
    for r in c2:  # print gaps > 60 s
        t = r["ts"]
        if prev and (int(t[11:13])*3600+int(t[14:16])*60+float(t[17:23])) - (int(prev[11:13])*3600+int(prev[14:16])*60+float(prev[17:23])) > 60:
            print("gap", prev, "->", t)
        prev = t
    print("hosts", len({r["host_header"] for r in c2}))
