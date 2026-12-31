"""committed.py NAME PACKET ADDRESS: take a matched reader from the committed bodies.bin and records.json of its packet

For RE-008-node115-register-validator: its dependency ed25519-consensus 2.1.0 is not in the local cache, so it is not rebuilt here.
"""
import json, os, struct, sys
from pathlib import Path
from engine import Node, ROOT
name, packet, va = sys.argv[1], ROOT / "research/work-items" / sys.argv[2], int(sys.argv[3], 16)
m = next(m for m in json.loads((packet / "records.json").read_text())["models"] if int(m["address"], 16) == va)
raw = (packet / "bodies.bin").read_bytes()[m["source_offset"]:m["source_offset"] + m["bytes"]]
node, sites = Node(), {}
want = {int(t, 16) for t in json.loads((Path(__file__).parent / "wanted.json").read_text())}
for f in m["fields"]:
    if f["kind"] == 2:
        start = va + f["offset"] + struct.unpack("<i", node.read(va + f["offset"], 4))[0] - f["addend"]
        if start in want:
            sites[start] = [[va, f["offset"], 2, f["addend"], m["symbol"], 0]]
owner = dict(size=m["bytes"], symbol=m["symbol"], obj=f"{sys.argv[2]}/bodies.bin", raw=raw.hex(), rows=[[f["offset"], f["kind"], f["addend"], f["symbol"]] for f in m["fields"]])
(Path(os.environ["CAPS"]) / f"{name}.json").write_text(json.dumps(dict(name=name, owners={va: owner}, objects={}, sites=sites, frames={}), sort_keys=True))
print(name, "sites", [hex(s) for s in sites])
