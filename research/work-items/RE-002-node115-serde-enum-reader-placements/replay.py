"""Reconcile the two independently compiled node #115 enum reader comparisons."""
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
DISPATCH = HERE.parent / "RE-002-node115-serde-dispatch-references"
READERS = HERE.parent / "RE-002-node115-serde-json-variant-link"
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
sys.path.insert(0, str(ROOT / "tools"))
from elf_index import sections  # noqa: E402
from fde_extents import fde_extents  # noqa: E402


def digest(data):
    return sha256(data).hexdigest()


def require(ok, item):
    if not ok:
        raise ValueError(item)


def reconstruct():
    inputs = {}

    def read(path, expected):
        raw = path.read_bytes()
        require(digest(raw) == expected, path)
        inputs[str(path.relative_to(ROOT))] = expected
        return raw

    earlier = json.loads(read(DISPATCH / "linked-comparison.json",
        "963912ba48980d8b1c601251907d71733113c0080dbd708ebec08815b94ff842"))
    original = read(DISPATCH / "linked-code.bin",
        "4765fc700cf33c27ea9040a4a1b07d8798958cde8c8f1f50cde333e85fef1e41")
    require(earlier["target_sha256"] == TARGET, "dispatcher target")
    old = {r["id"]: r for r in earlier["records"]}
    result, totals = [], Counter()
    node = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(digest(node) == TARGET, "node digest")
    frames = {r["start"]: r["end"] for r in fde_extents(node)[1] if r["section"] == ".text"}
    text, = [s for s in sections(node) if s["name"] == ".text"]
    shift = text["offset"] - text["address"]
    for group, report_hash, code_hash in (
        ("linked", "3e664be63a6bd013992b70eb9af2592300cf018f404af37164a71cee1b6c6464",
                   "65f739f762105dfc933db841f31b8f79eb3ed55fde0139c71f13a903363de4e3"),
        ("partial", "9d6ceef3dd6cf73c2a064531ee2c60856ad21d8307e627149c98737b028262f9",
                    "9584c070676d677da44a07edd7ba28c9ff2ff4468754561c0c38f4727510e3ec"),
    ):
        report = json.loads(read(READERS / f"{group}-comparison.json", report_hash))
        archive = read(READERS / f"{group}-code.bin", code_hash)
        require(report["target_sha256"] == TARGET, "reader target")
        for index, variant in enumerate(report["records"]):
            uid = variant["id"]
            row = old.pop(uid)
            a, b = row["start"], row["end"]
            require(frames[a] == b and b-a == variant["length"], uid)
            require(row["unlinked_sha256"] == variant["unlinked_sha256"], uid)
            start = row["source_offset"]
            before = original[start:start+b-a]
            require(digest(before) == row["source_body_sha256"], uid)
            code = bytearray(before)
            left = {r["offset"]: r for r in row["relocations"]}
            known = {r["offset"]: r for r in row["fields"]}
            added, reused = [], []
            for field in variant["fields"]:
                pos = field["offset"]
                require(0 <= pos <= b-a-4, uid)
                rel = struct.pack("<i", field["destination"] + field["addend"] - a - pos)
                if pos in known:
                    prev = known.pop(pos)
                    require(prev["kind"] == field["kind"] and prev["addend"] == field["addend"]
                            and code[pos:pos+4] == rel, (uid, "existing operand", pos))
                    reused.append(pos)
                else:
                    slot = left.pop(pos)
                    require(slot["kind"] == field["kind"] and slot["addend"] == field["addend"]
                            and slot["width"] == 4 and code[pos:pos+4] == bytes(4), (uid, pos))
                    code[pos:pos+4] = rel
                    added.append(pos)
            require(not known and set(left) == {r[0] for r in variant.get("unresolved", [])}, uid)
            require(all(code[i:i+4] == bytes(4) for i in left), uid)
            offset = variant["offset"]
            require(code == archive[offset:offset+b-a] and digest(code) == variant[group+"_sha256"], uid)
            target = node[a+shift:b+shift]
            require(digest(target) == variant["target_body_sha256"] == row["target_body_sha256"], uid)
            holes = {pos+i for pos in left for i in range(4)}
            diffs = [i for i, (x, y) in enumerate(zip(code, target, strict=True)) if x != y]
            require(set(diffs) <= holes and (not diffs) == (not left) == (group == "linked"), uid)
            for pos in added + reused:
                delta = int.from_bytes(code[pos:pos+4], "little")
                require(((delta + 8) & 0xffffffff).to_bytes(4, "little") != target[pos:pos+4], uid)
            changed = [i for i, (x, y) in enumerate(zip(before, code, strict=True)) if x != y]
            require(len(changed) == (b-a) - len(diffs) - row["after"], uid)
            totals.update(bytes=b-a, exact=int(not left), added=len(added), retained=len(reused),
                          remaining=len(left), differences=len(diffs), gained=len(changed))
            result.append(dict(id=uid, start=a, end=b, group=group, index=index,
                               source_offset=offset, source_body_sha256=digest(code),
                               predecessor_sha256=digest(before), added=added,
                               differences=diffs, relocations=list(left.values())))
    require(len(result) == 231 and totals == dict(bytes=83950, exact=69, added=1438, retained=367,
            remaining=290, differences=1116, gained=5342), totals)
    return dict(target_sha256=TARGET, inputs=inputs, totals=totals, records=result)


if __name__ == "__main__":
    result = reconstruct()
    require(result == json.loads((HERE / "comparison.json").read_bytes()), "reader comparison drift")
    print(TARGET, result["totals"])
