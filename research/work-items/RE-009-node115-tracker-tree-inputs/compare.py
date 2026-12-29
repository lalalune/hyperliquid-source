"""Rebuild historical VTG evidence with the later, independently pinned interpreter."""
import hashlib
import json
import runpy
import sys
from pathlib import Path

OLD = "9bcfa7339e2ba137e47f7be9172dc14fd22a135e5352e9647961a9e97b346a0f"
NEW = "f646596998e8bab825bc2c74037ff4e106696b8001999755cd9f341ed466dd92"
TOOL = "tools/x86_115.py"
if not __debug__ or sys.argv[1:] not in (["record-root"], ["p-variants"]):
    raise SystemExit("Use normal Python with one of record-root or p-variants")
root = Path(__file__).resolve().parents[3]
here = root / "research/work-items" / ("RE-009-node115-vtg-" + sys.argv[1])
assert hashlib.sha256((root / TOOL).read_bytes()).hexdigest() == NEW
expected = json.loads((here / "records.json").read_bytes())
scope = runpy.run_path(str(here / "verify.py"))
assert Path(scope["X"].__file__).resolve() == root / TOOL
assert scope["PINS"] == expected["pins"] and expected["pins"][TOOL] == OLD
# Only this process uses the second digest. Both the live interpreter
# and the prior evidence retain exact identities. No files are rewritten.
scope["PINS"][TOOL] = NEW
expected["pins"][TOOL] = NEW
records, lines = scope["build"]()
assert (here / "oracle.tsv").read_bytes() == ("\n".join(lines) + "\n").encode()
actual = json.dumps(records, indent=1, sort_keys=True) + "\n"
reference = (here / "records.json").read_text(encoding="utf-8")
assert reference.count(OLD) == 1 and actual == reference.replace(OLD, NEW)
print(here.name, "equal records after exact interpreter pin substitution, oracle lines", len(lines))
