"""Recheck the two early builds, including the unsuccessful exterior models."""
from pathlib import Path
import sys

from extract import EXTERNAL, HERE, ROWS, require, u
from forecast import redacted

v = redacted(0)
lines = []
for path in ("work", "iter"):
    obj = u.Object((Path(sys.argv[1]) / path / "first.o").read_bytes())
    for sym, _, sec, _, _ in obj.syms:
        name = obj.text(sym)
        if name in ROWS:
            actual = bytes.fromhex(v.models[ROWS[name]]["body"])
            label = "ET_REL"
        elif name in EXTERNAL:
            actual = v.code(EXTERNAL[name])
            label = "exterior"
        else:
            continue
        body = obj.section(sec)
        rel = obj.relocations(sec)
        ranges = [(k, 4) for k in rel]
        ok = u.same_code(body, ranges, actual)
        lines.append(f"{path} {name} {label} {len(body)} {len(actual)} {ok}")
        if not ok:
            diff = next((k for k, (x, y) in enumerate(zip(actual, body)) if x != y and
                         all(not a <= k < a+n for a, n in ranges)), None)
            lines.append(f"  first {diff}")
            lines.append("  refs " + " ".join(f"{k:x}/{kind}" for k, (kind, _, _) in list(rel.items())[-4:]))
require("\n".join(lines)+"\n" == (HERE / "trials.log").read_text(), "trial drift")
print("PASS two early builds and all four recorded exterior mismatches")
