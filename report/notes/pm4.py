"""Run-4 Procmon CSV: time range, process tree of the sample, Citymapper activity, autostart writes."""
import csv, sys, collections
f = sys.argv[1]
rd = csv.reader(open(f, encoding="utf-8-sig", errors="replace"))
hdr = next(rd); ix = {h: i for i, h in enumerate(hdr)}
T, P, PID, OP, PATH, RES, DET = (ix[k] for k in ("Time of Day", "Process Name", "PID", "Operation", "Path", "Result", "Detail"))
first = last = None; n = 0
interesting = []; ops = collections.Counter(); runw = []
for r in rd:
    n += 1
    t = r[T]; first = first or t; last = t
    pn, op, path = r[P], r[OP], r[PATH]
    pl = path.lower()
    if op == "Process Create" or op == "Process Exit" and pn.lower() in ("virus.exe", "colorcpl.exe", "rchqd.exe"):
        interesting.append((t, pn, r[PID], op, path, r[DET][:160]))
    if "citymapper" in pl:
        ops[(pn, r[PID], op, r[RES])] += 1
        if op in ("CreateFile", "WriteFile", "SetDispositionInformationFile", "SetRenameInformationFile", "SetBasicInformationFile") and ops[(pn, r[PID], op, r[RES])] <= 3:
            interesting.append((t, pn, r[PID], op, path, r[RES] + " " + r[DET][:120]))
    keys = ("\\run", "\\runonce", "winlogon", "startup", "\\services\\")
    if op.startswith("RegSetValue") and any(k in pl for k in keys) and pn.lower() in ("virus.exe", "colorcpl.exe", "explorer.exe", "rchqd.exe"):
        runw.append((t, pn, r[PID], op, path, r[DET][:120]))
print("events", n, "first", first, "last", last)
print("== process create / sample exits / citymapper file ops")
for x in interesting: print(" | ".join(x))
print("== citymapper op counts"); [print(k, v) for k, v in ops.most_common(40)]
print("== autostart-like registry writes by sample processes"); [print(" | ".join(x)) for x in runw[:40]]
