#!/usr/bin/env python3
"""Classify byte-window ids present before merge 2b3694743 and absent at a later revision.

Each missing id is classed as: same-extent (another id holds the exact target/start/end),
covered (one window at the later revision spans the extent), or uncovered. Read-only; needs a
full clone because it reads old revisions with git show."""
import importlib.util, pathlib, sys
root = pathlib.Path(__file__).resolve().parents[3]
spec = importlib.util.spec_from_file_location("registry_loss", root / "tools" / "registry_loss.py")
rl = importlib.util.module_from_spec(spec); spec.loader.exec_module(rl)
old_rev = sys.argv[1] if len(sys.argv) > 1 else "2b3694743^1"
new_rev = sys.argv[2] if len(sys.argv) > 2 else "HEAD"
old, new = rl.windows(old_rev), rl.windows(new_rev)
missing = sorted(i for i in old if i not in new)
exact, spans = {}, {}
for w in new.values():
    exact.setdefault((w.get("target"), w.get("start"), w.get("end")), w["id"])
    spans.setdefault(w.get("target"), []).append((w.get("start"), w.get("end"), w["id"]))
def num(v):
    return int(v, 16) if isinstance(v, str) else v
counts = {"same-extent": 0, "covered": 0, "uncovered": 0}
for i in missing:
    w = old[i]; key = (w.get("target"), w.get("start"), w.get("end"))
    if key in exact:
        cls, by = "same-extent", exact[key]
    else:
        s, e = num(w.get("start")), num(w.get("end"))
        by = next((j for a, b, j in spans.get(w.get("target"), []) if num(a) <= s and num(b) >= e), None)
        cls = "covered" if by else "uncovered"
    counts[cls] += 1
    print(cls, i, w.get("start"), w.get("end"), by or "-")
print(old_rev, "->", new_rev, "missing", len(missing), counts)
