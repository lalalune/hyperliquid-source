"""Rebuild the four BLAKE3 SIMD objects and compare their linked bytes offline."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
import tarfile
import tempfile

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from elf_index import sections

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
CRATE = "0aa83c34e62843d924f905e0f5c866eb1dd6545fc4d719e803d9ba6030371fce"
CENSUS = PACKET.parent / "RE-002-node115-native-libs-wave2-census/census.json"


def digest(data):
    return hashlib.sha256(data).hexdigest()


def require(condition, message):
    if not condition:
        raise ValueError(message)


def section(image, name):
    rows = [row for row in sections(image) if row["name"] == name]
    require(len(rows) == 1, f"missing or ambiguous {name}")
    row, = rows
    start = row["offset"]
    return row["address"], image[start:start + row["size"]]


def link(obj, ld, text_va, ro_va):
    script = obj.with_suffix(".ld")
    script.write_text(f"SECTIONS {{ .rodata {ro_va:#x} : {{ *(.rodata) }} "
                      f".text {text_va:#x} : {{ *(.text) }} }}\n", encoding="utf-8")
    image = obj.with_suffix(".elf")
    subprocess.run([ld, "-T", script, "-o", image, obj], check=True)
    data = image.read_bytes()
    addr, body = section(data, ".text")
    require(addr == text_va and section(data, ".rodata")[0] == ro_va, "section placement")
    return body


def rebuild(args, scratch):
    target = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(digest(target) == TARGET and digest(args.crate.read_bytes()) == CRATE, "input digest")
    code_va, code = section(target, ".text")
    const_va, constants = section(target, ".rodata")
    census = json.loads(CENSUS.read_text(encoding="utf-8"))["records"]
    records, objects, linked_code = [], [], bytearray()
    with tarfile.open(args.crate, "r:gz") as crate:
        for variant in ("sse2", "sse41", "avx2", "avx512"):
            filename = f"blake3_{variant}_x86-64_unix.S"
            source = scratch / filename
            source.write_bytes(crate.extractfile(f"blake3-1.8.5/c/{filename}").read())
            obj = source.with_suffix(".o")
            subprocess.run([args.cc, "-fcf-protection=full", "-c", source, "-o", obj], check=True)
            image = obj.read_bytes()
            _, original = section(image, ".text")
            _, table = section(image, ".rodata")
            _, rel = section(image, ".rela.text")
            relocs = list(struct.iter_unpack("<QQq", rel))
            offset = constants.find(table)
            require(len(table) and offset >= 0 and constants.find(table, offset + 1) == -1,
                    f"{variant}: expected one complete constant table")
            table_va = const_va + offset
            rows = sorted((r for r in census if r["crate"] == "blake3"
                           and r["symbol"].endswith("_" + variant)), key=lambda r: r["start"])
            start = rows[0]["start"]
            require(rows[-1]["end"] - start == len(original), f"{variant}: object extent")
            expected_relocs = [(r["start"] - start + x["offset"], x["kind"], x["addend"])
                               for r in rows for x in r["relocations"]]
            require([(p, i & 0xffffffff, a) for p, i, a in relocs] == expected_relocs,
                    f"{variant}: relocation table disagrees with original compilation")
            good = link(obj, args.ld, start, table_va)
            shifted = link(obj, args.ld, start, table_va + 64)
            require(len(good) == len(shifted) == len(original), f"{variant}: linked length")
            cursor = 0
            for r in rows:
                lo, hi = r["start"] - start, r["end"] - start
                require(lo == cursor, f"{variant}: gap or overlap at {lo}")
                cursor = hi
                target_body = code[r["start"] - code_va:r["end"] - code_va]
                built = good[lo:hi]
                require(digest(original[lo:hi]) == r["source_body_sha256"], r["symbol"])
                require(digest(target_body) == r["target_body_sha256"] and built == target_body,
                        f"{r['symbol']}: raw mismatch")
                require(shifted[lo:hi] != target_body, f"{r['symbol']}: negative control")
                records.append(dict(id=r["id"], symbol=r["symbol"], start=r["start"], end=r["end"],
                                    offset=len(linked_code), sha256=digest(built),
                                    before_raw_equal_bytes=sum(x == y for x, y in zip(original[lo:hi], built)),
                                    linked_raw_equal_bytes=len(built), relocations=len(r["relocations"]),
                                    shifted_mismatch_bytes=sum(x != y for x, y in zip(shifted[lo:hi], built))))
                linked_code.extend(built)
            objects.append(dict(variant=variant, source=filename, source_sha256=digest(source.read_bytes()),
                                text_va=start, text_size=len(good), rodata_va=table_va, rodata_size=len(table),
                                rodata_sha256=digest(table), table_hits=1))
    report = dict(target_sha256=TARGET, crate_sha256=CRATE, objects=objects, records=records)
    return {"linked-comparison.json": (json.dumps(report, indent=2) + "\n").encode(), "linked-code.bin": bytes(linked_code)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("crate", type=Path)
    parser.add_argument("--cc", default="gcc")
    parser.add_argument("--ld", default="ld")
    parser.add_argument("--output-dir", type=Path, help="Write results here instead of checking the packet")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as scratch:
        results = rebuild(args, Path(scratch))
    for name, data in results.items():
        if args.output_dir is None:
            require(data == (PACKET / name).read_bytes(), f"{name} changed")
        else:
            (args.output_dir / name).write_bytes(data)
        print(f"{digest(data)}  {name}")


if __name__ == "__main__":
    main()
