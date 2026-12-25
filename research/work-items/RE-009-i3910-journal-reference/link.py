"""Optional cross-check with the earlier, disjoint journal-placement evidence."""
import argparse
import json
from pathlib import Path
import struct
from check import HERE, NODE, digest, refs, require


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("placement", type=Path, help="RE-009-i3910-journal-placement directory")
    args = parser.parse_args()
    predicted = (args.placement / "comparison.json").read_bytes()
    require(digest(predicted) == "7e26b8ebcf1ba64134701ae781f89dd7151f35ce56e1a027d53c3610bf785f90",
            "journal-placement evidence digest")
    previous = {r["start"]: r for r in json.loads(predicted)["records"]}
    code = json.loads((HERE / "unplaced.json").read_text())
    target = refs.Target()
    require(digest(target.elf.data) == NODE, "wrong ELF")
    for current in json.loads((HERE / "records.json").read_text()):
        rec = previous[current["start"]]
        va = int(current["start"], 16)
        unit = current["harness"].removeprefix("journal-reference-")
        out = bytearray.fromhex(code[unit + "/" + current["start"]])
        require(digest(out) == current["sha256"] == rec["raw_sha256"], "different unplaced input")
        for old, new in zip(rec["fields"], current["fields"], strict=True):
            pos = old["offset"]
            require((pos, old["type"], old["width"]) == (new["offset"], new["kind"], 4), "field mismatch")
            require(new["delta"] == 0 and out[pos:pos + 4] == bytes(4), "addend or filled field")
            referent = int(old["referent"], 16)
            require(target.plt.get(referent, hex(referent)) == new["to"], "different referent")
            dest = int(old["destination"], 16)
            require((target.node.pointer[dest] if new["kind"] in refs.GOT else dest) == referent, "GOT slot")
            struct.pack_into("<i", out, pos, dest - va - pos - 4)
        require(digest(out) == rec["placed_sha256"] and out == target.read(va, len(out)), "linked caller")
        print(f"PASS {va:#x} {len(current['fields'])} placements, {len(out)} B equal, sha256 {digest(out)}")


if __name__ == "__main__":
    main()
