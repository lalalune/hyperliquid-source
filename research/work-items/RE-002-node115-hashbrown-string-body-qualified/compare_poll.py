"""Recover the String poll_data comparison from the compile-only dispatch probe."""
from pathlib import Path
import argparse
from io import BytesIO
import json
import struct
import sys

PACKET = Path(__file__).resolve().parent
SIBLING = PACKET.parent / "RE-002-node115-hashbrown-dispatch-slots-raw"
sys.path.insert(0, str(SIBLING))
import rebuild as dispatch
from rebuild import digest, require, TARGET, ROOT, ELFFile, compare, fde_extents

SLOT = 0x6430520
START = 0x2ce1c90
NEIGHBORS = {32: 0x2ce1c80, 40: 0x2ce1c60, 48: 0x2ce1d80}


def analyze(build):
    data = (SIBLING / "records.json").read_bytes()
    require(digest(data) == "d1f93b3446debca1f786131f72b3e3179a082efa601e895d99772c0f8b6f961a",
            "dispatch records")
    prior = json.loads(data)
    table, = [t for t in prior["tables"] if t["role"] == "String"]
    reference, = table["accepted"]
    require(reference["address"] == SLOT and table["layout"] == [24, 8], "compiler dispatch")
    info = table["sources"]["24"]
    code = build / info["member"]
    methods, _ = dispatch.load([code])
    body, refs, member = methods[info["symbol"]]
    require(len(body) == 218 and digest(body) == info["sha256"] and refs == info["relocations"],
            "unmodified compiler section")
    require([r["offset"] for r in refs] == [67, 87, 114, 126, 184, 200, 208, 214], "eight fields")
    require(all(body[r["offset"]:r["offset"]+4] == bytes(4) and r["addend"] == -4 for r in refs),
            "unplaced bytes")
    image = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(digest(image) == prior["target_sha256"] == TARGET, "target digest")
    elf = ELFFile(BytesIO(image))
    text = elf.get_section_by_name(".text")
    bias = text["sh_offset"] - text["sh_addr"]
    frames = {r["start"]: r for r in fde_extents(image)[1] if r["section"] == ".text"}
    slots = {q-SLOT: v for q, kind, v in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())
             if SLOT <= q <= SLOT+48 and kind == 8}
    require(slots == {0: 0x242f010, 24: START, **NEIGHBORS}, "complete body table")
    for k, v in NEIGHBORS.items():
        row, = [r for r in prior["records"] if r["start"] == v]
        require(row["address"] == SLOT and row["offset"] == k and row["role"] == "String"
                and row["source_body_sha256"] == digest(image[bias+v:bias+frames[v]["end"]]),
                "raw neighbor")
    target = image[bias+START:bias+frames[START]["end"]]
    result = compare(body, target, refs)
    require(result == reference["adjacent"]["24"]["comparison"] and result["raw_equal_bytes"] == 186
            and result["relocation_bytes"] == 32 and result["relocation_qualified"], "partial only")
    siblings = []
    for v, f in sorted(frames.items()):
        if v == START or f["end"] != v+218:
            continue
        candidate = image[bias+v:bias+f["end"]]
        score = compare(body, candidate, refs)
        require(not score["relocation_qualified"], "ambiguous extent")
        siblings.append(dict(start=v, target_sha256=digest(candidate), raw=score["raw_equal_bytes"],
                             outside=score["equal_non_relocation_bytes"]))
    require(len(siblings) == 124 and max(r["outside"] for r in siblings) == 24, "other extents")
    require(not compare(body, target, [])["relocation_qualified"], "raw mismatch")
    for i in range(len(refs)):
        require(not compare(body, target, refs[:i]+refs[i+1:])["relocation_qualified"], "missing field")
    for i in range(218):
        corrupt = bytearray(body)
        corrupt[i] ^= 1
        covered = any(r["offset"] <= i < r["offset"]+4 for r in refs)
        require(compare(corrupt, target, refs)["relocation_qualified"] == covered, "mask control")
    frame = frames[START]
    record = dict(id="node115-string-body-qualified-2ce1c90", start=START, end=frame["end"],
                  fde=frame["fde"], lsda=frame["lsda"], bytes=218, source_offset=0,
                  source_body_sha256=digest(body), target_body_sha256=digest(target),
                  compiler_member=member, symbol=info["symbol"], dispatch_slot=SLOT+24,
                  dependency="vendored-crates", comparison=result, relocations=refs)
    records = dict(target_sha256=TARGET, bodies_sha256=digest(body), records=[record],
                   sibling_records_sha256=digest(data), other_equal_extents=siblings)
    print("0x2ce1c90 raw 186/218, 186/186 outside 8 unresolved compiler fields,",
          len(siblings), "rejected equal extents")
    return {"bodies.bin": body, "records.json": (json.dumps(records, indent=2)+"\n").encode()}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build", type=Path, help="fresh output directory produced by the dispatch replay")
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    for name, data in analyze(args.build).items():
        if args.output_dir:
            (args.output_dir / name).write_bytes(data)
        else:
            require(data == (PACKET / name).read_bytes(), "different "+name)
        print(digest(data), name)
