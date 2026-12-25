"""RE-001 #3925. Place the six #115 SeqDeU8 visitors from independent references."""
import argparse
import json
from collections import Counter
from hashlib import sha256
from functools import cache
from io import BytesIO
from pathlib import Path
import sys

from elftools.elf.elffile import ELFFile

HERE = Path("research/work-items/RE-001-i3925-vaults-u8-placed")
PROOF = HERE.with_name("RE-001-i3925-vaults-u8-visitor-bindings")
SHARD = Path("research/byte-windows/dep-vendored-crates-06.json")
PROOF_HASH = "0005d038a7fb39777dc64857a35d6a7b86a11d2b762e2e95dff184f680988428"
sys.path.insert(0, str(Path.cwd() / "tools"))
sys.path.insert(0, str(PROOF.resolve()))
if sha256((PROOF / "verify.py").read_bytes()).hexdigest() != PROOF_HASH:
    raise ValueError("visitor predictor has changed")
import verify as visitor
from byte_progress import compare, digest, loads_evidence, require
from byte_windows_io import replace_windows


def masked_plans():
    records = loads_evidence(visitor.checked(visitor.CENSUS / "windows.json", visitor.INDEX))["records"]
    obj = visitor.checked(visitor.CENSUS / "bodies.bin", visitor.BODIES)
    binary = visitor.checked(Path("artifacts/node/115/hl-node"), visitor.NODE)
    text = ELFFile(BytesIO(binary)).get_section_by_name(".text")
    base = text["sh_addr"] - text["sh_offset"]
    held = sorted((r["start"], r["end"]) for name in visitor.VAULTS for r in visitor.group(records, name))
    require(len(held) == 6 and sum(b-a for a, b in held) == 1401, "six whole FDEs")
    masked = bytearray(binary)
    for a, b in held:
        masked[a-base:b-base] = bytes(b-a)
    plans = visitor.Witnesses(masked, held, obj).predict(records)
    require(sorted((a, a+len(p)) for a, _, p, _, _ in plans) == held, "extent changed")
    return sorted(plans), binary, base


def prior_body(row, length):
    source = row["source"]
    require(source["encoding"] == "binary" and source.get("length", length) == length, "prior extent")
    pos = source["offset"]
    data = Path(source["path"]).read_bytes()[pos:pos+length]
    require(len(data) == length and digest(data) == source["body_sha256"], "prior digest")
    return data


@cache
def reference_records(path):
    data = Path(path).read_bytes()
    pins = loads_evidence(Path("research/byte-windows.json").read_bytes())["evidence_sha256"]
    require(digest(data) == pins[path], "original relocation record digest")
    return loads_evidence(data)["records"]


def prior_fields(old):
    ref = old["relocations"]
    first, index, last = ref["pointer"]
    require((first, last) == ("records", "relocations"), "original relocation pointer")
    record = reference_records(ref["path"])[index]
    require(record["start"] == old["start"] and record["end"] == old["end"] and
            record["source_offset"] == old["source"]["offset"] and
            record["source_body_sha256"] == old["source"]["body_sha256"], "relocation record owner")
    return record["relocations"]


def build():
    plans, binary, base = masked_plans()
    frozen = b"".join(body for _, _, body, _, _ in plans)
    print("predictions in address order", digest(frozen))
    rows = loads_evidence(SHARD.read_bytes())["windows"]
    records, changes = [], {}
    count = Counter()
    for a, original, body, fields, alternate in plans:
        size = len(original)
        end = a + size
        item, = [w for w in rows if w["start"] < end and w["end"] > a and w["target"] == "node115"]
        old = item["prior_candidate"] if item.get("placement_evidence") == str(HERE / "records.json") else item
        require((old["component"], old["id"], old["start"], old["end"]) ==
                ("vaults", f"node115-w20-serde-core-{a:x}", a, end), "owner or bounds")
        before = prior_body(old, size)
        target = binary[a-base:end-base]
        require(digest(target) == old["target_body_sha256"], "target digest")
        report = compare(before, target, prior_fields(old))
        require(report["relocation_qualified"] and not report["raw_equal"], "expected a partial placement")
        require(compare(body, target, [])["raw_equal"], "placed bytes differ")
        allowed = {i for off in fields for i in range(off, off+4)}
        require(set(report["raw_difference_offsets"]) <= allowed, "changed a non-reference byte")
        require(all(before[i] == body[i] == original[i] for i in range(size) if i not in allowed),
                "unrelated change from unplaced object")
        wrong = [i for i in range(size) if alternate[i] != target[i]]
        require(wrong == ([124, 125] if size == 219 else []), "alternate amount type")
        destinations = []
        for off in fields:
            moved = bytearray(body)
            moved[off] ^= 1
            require(not compare(moved, target, [])["relocation_qualified"], "no mask allowed")
            destinations.append(dict(offset=off, address=visitor.pc(body, a, off)))
        pos = count["length"]
        raw = report["raw_equal_bytes"]
        print(hex(a), raw, "->", size, "of", size, "prior differences", report["raw_difference_offsets"])
        source = dict(path=str(HERE / "placed.bin"), encoding="binary", offset=pos, length=size,
                      body_sha256=digest(body))
        replacement = dict(old, source=source, prior_candidate=old,
                           placement_evidence=str(HERE / "records.json"),
                           boundary_basis="Six complete .text FDEs held out together for serde_core SeqDeU8 placement")
        del replacement["relocations"]
        if item is not old:
            require(item == replacement, "registered placement drift")
        changes[item["id"]] = replacement
        records.append(dict(id=item["id"], start=a, end=end, source=source,
                            object_sha256=digest(original), before_sha256=digest(before),
                            prior=report, placed_fields=destinations, alternate_offsets=wrong))
        count.update(length=size, raw=raw, controls=len(fields), alternate=bool(wrong))
    require(count == dict(length=1401, raw=1253, controls=57, alternate=3), dict(count))
    print("before 1253/1401, placed 1401/1401 without masks, 57 single-bit controls and 3 wrong-type controls")
    return changes, frozen, dict(node_sha256=visitor.NODE, predictor_sha256=PROOF_HASH, records=records)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--register", action="store_true")
    args = parser.parse_args()
    changes, placed, doc = build()
    files = {HERE / "placed.bin": placed, HERE / "records.json": (json.dumps(doc, indent=2) + "\n").encode()}
    for path, data in files.items():
        if args.write:
            path.write_bytes(data)
        require(path.read_bytes() == data, str(path))
    if args.register:
        pins = loads_evidence(Path("research/byte-windows.json").read_bytes())["evidence_sha256"]
        pins.update({str(path): digest(data) for path, data in files.items()})
        replace_windows(Path.cwd(), changes, evidence_sha256=pins)


if __name__ == "__main__":
    main()
