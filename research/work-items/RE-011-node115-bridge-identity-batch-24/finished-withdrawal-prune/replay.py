"""Replay the six existing #115 FDE comparisons along the finished-index path."""
import json
import sys
from pathlib import Path

PACKET = Path(__file__).resolve().parent.parent
ROOT = PACKET.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare, digest, require  # noqa: E402
from elf_index import sections  # noqa: E402
from fde_extents import eh_frame_records  # noqa: E402

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
image = (ROOT / "artifacts/node/115/hl-node").read_bytes()
require(digest(image) == SHA, "node #115")
print("Linux x86-64 #115", SHA)
secs = sections(image)
text, = (s for s in secs if s["name"] == ".text")
bounds = {f["start"]: f["end"] for f in eh_frame_records(image, secs)[1]}
paths = {
    PACKET.with_name("RE-011-node115-bridge-identity-batch-16"): [0x44D7B10],
    PACKET: [0x44D7860, 0x3CEA540, 0x454FE50, 0x3877FA0],
    PACKET.with_name("RE-001-node115-alt-l1map-rows"): [0x3DD3110],
}
calls = {}
for path, starts in paths.items():
    records = json.loads((path / "records.json").read_bytes())
    require(records.get("sha256", records.get("target_sha256")) == SHA, path.name)
    bodies = (path / "bodies.bin").read_bytes()
    for start in starts:
        row, = (r for r in records["records"] if r["start"] == start)
        end = row["end"]
        require(bounds[start] == end, "extent")
        offset = text["offset"] + start - text["address"]
        target = image[offset:offset + end - start]
        offset = row["source_offset"]
        source = bodies[offset:offset + end - start]
        require(digest(target) == row.get("target_sha256", row.get("target_body_sha256")), "target")
        require(digest(source) == row["source_body_sha256"], "source")
        rel = row["relocations"]
        result = compare(source, target, rel)
        require(result["relocation_qualified"] and not result["raw_equal"], "comparison")
        if "comparison" in row:
            require(result == row["comparison"], "recorded raw differences")
        expected = {op["offset"]: int(op.get("slot", op["destination"]), 16)
                    for op in row.get("operands", [])}
        for i, r in enumerate(rel):
            p = r["offset"]
            require(r["width"] == 4 and r["addend"] == -4 and source[p:p+4] == bytes(4), "RELA")
            dest = start + p + 4 + int.from_bytes(target[p:p+4], "little", signed=True)
            require(dest == r.get("observed_destination", expected.get(p)), "operand")
            if r["kind"] == 4 and target[p-1] == 0xe8:
                calls[start + p - 1] = dest
            require(not compare(source, target, rel[:i] + rel[i+1:])["relocation_qualified"], "omission")
        print(f"{start:#x}..{end:#x} raw {result['raw_equal_bytes']}/{end-start}",
              f"non-relocation {result['equal_non_relocation_bytes']}/{result['non_relocation_bytes']}",
              f"operands verified and omissions rejected {len(rel)}")
for site, target in [(0x44D7EDD, 0x3CE0AC0), (0x44D7AF4, 0x3CEA540),
                     (0x3CEA5A9, 0x454FE50), (0x3CEA6A6, 0x3877FA0),
                     (0x387816A, 0x35BBAF0), (0x3CEA7DB, 0x3DD3110)]:
    require(calls[site] == target and target in bounds, "ledger edge")
    print(f"{site:#x} -> {target:#x}")
