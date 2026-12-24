"""Control: the build of driver.rs still gives the JSON DelayedAction reader 0x1f5ab90 (registered by
RE-010-node115-agy-wire-delayed-action, no credit here). Usage: parent.py [DEPS]. Builds once; reads the node, never runs it."""
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
if len(sys.argv) > 1:
    os.environ["HL_AGY_DEPS"] = sys.argv[1]
import verify

node = verify.Node()
found = verify.build()
t = dict(va=0x1f5ab90, size=6064, symbol="deserialize_struct")
hit = verify.pick(node, found, t)
verify.check(hit is not None, "no 6064-byte deserialize_struct equal to 0x1f5ab90 outside its relocation fields")
n, sym, body, rels, _ = hit
res = verify.compare(body, node.read(t["va"], t["size"]), verify.fields(rels))
print("0x1f5ab90 %d B, %d relocations, non-relocation %d/%d: %s" % (t["size"], n, res["equal_non_relocation_bytes"],
      res["non_relocation_bytes"], sym))
