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


EXPECTED_OFFLINE_LOG_EXACT = ['Ownership candidates 0x641cf50 0x64200a8 0x64625e0 0x647b398 0x64979a8', 'ParentVaultState candidates 0x641f170 0x6422228 0x6464750 0x647d4e0 0x6499b78', 'witnesses 0x1802580->0x641d030 0x1803930->0x641d090 0x184f030->0x641f1b0 0x184fbd0->0x641f1e0', 'Expected=0x641ce90->0x5c4f180 invalid_length=0x17fbb40 value.rs:1096:17=0x642e2b8 slot=0x64df520->0x1681da0', 'reader=0x1c46fa0 call=0x1c47cd8->0x17fdca0 2x 0x5f1876=Ntl reader=0x17d4770', 'reader=0x1935380 call=0x1935f9a->0x184e180 4x 0x5f209b=UsdcNtl reader=0x17cd340', 'byte callers 0x17fa99b 0x17faa09 0x1814f09 Ntl=0x25dec70 vtable=0x6432030->0x25eba00 shared_sink=0x18be120', 'byte callers 0x1805253 0x1868066 0x18680db UsdcNtl=0x25e0820 vtable=0x64325d0->0x25eb920 shared_sink=0x18be120', 'Ownership 0x17fdca0 FDE=0xcd3424 26:d=0x641cf50 33:v=0x641ce90 46:l=0x17fbb40 76:d=0x641cf50 83:v=0x641ce90 99:l=0x17fbb40 124:a=0x25dec70 209:p=0x642e2b8 215:g=0x64df520', 'ParentVaultState 0x184e180 FDE=0xcd87a0 31:d=0x641f170 38:v=0x641ce90 56:l=0x17fbb40 87:a=0x25e0820 160:d=0x641f170 167:v=0x641ce90 177:l=0x17fbb40 204:a=0x25e0820 238:p=0x642e2b8 244:g=0x64df520', 'witnesses 0x2f86b60->0x64626c0 0x2f880f0->0x6462730 0x2fd5d00->0x6464790 0x2fd6830->0x64647c0', 'Expected=0x64624d0->0x5c4f180 invalid_length=0x2f7fe90 value.rs:1096:17=0x6473f88 slot=0x64df520->0x1681da0', 'reader=0x332a1f0 call=0x332af28->0x2f81d60 2x 0x7db4bb=Ntl reader=0x2f65340', 'reader=0x31a1270 call=0x31a1e8a->0x2fd4b40 4x 0x7db4cd=UsdcNtl reader=0x2f59a60', 'byte callers 0x2f7eceb 0x2f7ed59 0x2fa06a9 Ntl=0x46a6d00 vtable=0x6490e30->0x46de1b0 shared_sink=0x3046740', 'byte callers 0x2f89ae3 0x2fef956 0x2fef9cb UsdcNtl=0x46a8810 vtable=0x6491250->0x46dd970 shared_sink=0x3046740', 'Ownership 0x2f81d60 FDE=0xda8ab8 26:d=0x64625e0 33:v=0x64624d0 46:l=0x2f7fe90 76:d=0x64625e0 83:v=0x64624d0 99:l=0x2f7fe90 124:a=0x46a6d00 209:p=0x6473f88 215:g=0x64df520', 'ParentVaultState 0x2fd4b40 FDE=0xdadcc4 31:d=0x6464750 38:v=0x64624d0 56:l=0x2f7fe90 87:a=0x46a8810 160:d=0x6464750 167:v=0x64624d0 177:l=0x2f7fe90 204:a=0x46a8810 238:p=0x6473f88 244:g=0x64df520', 'witnesses 0x47d99a0->0x6497a88 0x47dacb0->0x6497ae8 0x4826980->0x6499bb8 0x4827440->0x6499be8', 'Expected=0x64978f8->0x5c4f180 invalid_length=0x47d2d20 value.rs:1096:17=0x649cef8 slot=0x64df520->0x1681da0', 'reader=0x4bc4210 call=0x4bc4f48->0x47d4bf0 2x 0x91b7bd=Ntl reader=0x479a870', 'reader=0x4903120 call=0x4903d3a->0x48257c0 4x 0x91bfdb=UsdcNtl reader=0x47acc80', 'byte callers 0x47d1a6b 0x47d1ad9 0x47f19e9 Ntl=0x50bee00 vtable=0x64a0460->0x50d8d10 shared_sink=0x4892290', 'byte callers 0x47dc703 0x483cb26 0x483cb9b UsdcNtl=0x50bf6e0 vtable=0x64a08e0->0x50d8e70 shared_sink=0x4892290', 'Ownership 0x47d4bf0 FDE=0xf02d4c 26:d=0x64979a8 33:v=0x64978f8 46:l=0x47d2d20 76:d=0x64979a8 83:v=0x64978f8 99:l=0x47d2d20 124:a=0x50bee00 209:p=0x649cef8 215:g=0x64df520', 'ParentVaultState 0x48257c0 FDE=0xf08028 31:d=0x6499b78 38:v=0x64978f8 56:l=0x47d2d20 87:a=0x50bf6e0 160:d=0x6499b78 167:v=0x64978f8 177:l=0x47d2d20 204:a=0x50bf6e0 238:p=0x649cef8 244:g=0x64df520', 'predictions in address order 10d4a2c96607600033b267ad2bd08ff81a08aabab96b9805ce703582124e148b', '0x17fdca0 184 -> 219 of 219 prior differences [26, 27, 28, 29, 33, 34, 35, 36, 46, 47, 48, 49, 76, 77, 78, 79, 83, 84, 85, 86, 99, 100, 101, 102, 124, 125, 126, 209, 210, 211, 212, 215, 216, 217, 218]', '0x184e180 211 -> 248 of 248 prior differences [31, 32, 33, 34, 38, 39, 40, 41, 56, 57, 58, 59, 87, 88, 89, 160, 161, 162, 163, 167, 168, 169, 170, 177, 178, 179, 180, 204, 205, 206, 238, 240, 241, 244, 245, 246, 247]', '0x2f81d60 183 -> 219 of 219 prior differences [26, 27, 28, 29, 33, 34, 35, 36, 46, 47, 48, 49, 76, 77, 78, 79, 83, 84, 85, 86, 99, 100, 101, 102, 124, 125, 126, 127, 209, 210, 211, 212, 215, 216, 217, 218]', '0x2fd4b40 233 -> 248 of 248 prior differences [31, 32, 33, 34, 87, 88, 89, 90, 160, 161, 162, 163, 205, 206, 207]', '0x47d4bf0 208 -> 219 of 219 prior differences [26, 27, 28, 29, 76, 77, 78, 79, 124, 125, 126]', '0x48257c0 234 -> 248 of 248 prior differences [31, 32, 33, 34, 87, 88, 89, 160, 161, 162, 163, 204, 205, 206]', 'before 1253/1401, placed 1401/1401 without masks, 57 single-bit controls and 3 wrong-type controls']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
        raise AssertionError('offline.log exact mismatch')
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
