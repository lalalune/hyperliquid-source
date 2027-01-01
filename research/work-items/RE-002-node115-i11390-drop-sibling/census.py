"""Replay the #115 sibling and retain the six differences in the previous proposal."""
import json
from pathlib import Path
import runpy

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
# Use the existing comparison and ELF readers. The current layout stand-in
# owns the interval, so this packet never selects or registers replacements.
peer = runpy.run_path(str(HERE.parent / "RE-002-node115-partial-sibling-bodies-02/census.py"))
NODE, require, compare = (peer[k] for k in ("NODE", "require", "compare"))
node, body, relocations = (peer[k] for k in ("node", "body", "relocations"))
ID = "node115-dgs-36cfb00"


def owners():
    registry = json.loads((ROOT / "research/byte-windows.json").read_bytes())
    live, = [w for w in registry["windows"] if w["id"] == ID]
    return live, live["prior_candidate"]


def verify(doc):
    row, = doc["records"]
    require(doc["target_sha256"] == NODE, "target")
    result = peer["verify"](doc)
    live, old = owners()
    require(old["id"] == row["id"] and
            old["source"]["body_sha256"] == row["replaced_source_body_sha256"], "previous body")
    for field in ("start", "end", "target_body_sha256"):
        require(live[field] == old[field] == row[field], field)
    require(live["source"]["body_sha256"] == row["source_body_sha256"] and
            relocations(live) == row["relocations"], "stand-in disagreement")
    data, shift, slots, _ = node()
    for start in (row["start"], row["sibling_start"]):
        code = data[shift+start:shift+start+128]
        for off, prefix in [(32, b"\x4c\x8b\x2d"), (114, b"\xff\x25")]:
            disp = int.from_bytes(code[off:off+4], "little", signed=True)
            require(code[off-len(prefix):off] == prefix and start+off+4+disp == 0x64DF4A0 and
                    slots[0x64DF4A0] == 0x635DE30, "release slot")
    captured = data[shift+row["start"]:shift+row["end"]]
    prior = compare(body(old["source"], 128), captured, relocations(old))
    require(prior["non_relocation_difference_offsets"] == [28, 50, 51, 74, 78, 97] and
            row["replaced_differences"] == 6, "old mismatches")
    return result


if __name__ == "__main__":
    document = json.loads((HERE / "census.json").read_bytes())
    print("selection", json.dumps(document["selection"], sort_keys=True))
    print("verified", json.dumps(verify(document), sort_keys=True))
