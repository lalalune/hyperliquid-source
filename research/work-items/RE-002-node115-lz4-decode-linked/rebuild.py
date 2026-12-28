"""Rebuild and link the five native LZ4 safe-decompression windows offline."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import struct
import subprocess
import sys
import tarfile
import tempfile

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from elf_index import sections

NODE = ROOT / "artifacts/node/115/hl-node"
CENSUS = PACKET.parent / "RE-002-node115-native-libs-wave2-census/census.json"
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
CRATE = "57d27b317e207b10f69f5e75494119e391a96f48861ae870d1da6edac98ca900"
IMPORTS = ("__stack_chk_fail", "memcpy", "memmove")


def require(ok, message):
    if not ok:
        raise ValueError(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def section(image, name):
    row, = (r for r in sections(image) if r["name"] == name)
    return row["address"], image[row["offset"]:row["offset"] + row["size"]]


def link(obj, ld, imports, tables, rows):
    commands = [f"{name} = {va:#x};" for name, va in imports.items()]
    commands.append("SECTIONS {")
    commands.extend(f".{name} {va:#x} : {{ *(.rodata.{name}) }}" for name, va in tables.items())
    for row in rows:
        sym = row["symbol"]
        commands.append(f".{sym} {row['start']:#x} : {{ *(.text.{sym}) }}")
    commands.extend(("/DISCARD/ : { *(*) }", "}"))
    script = obj.with_suffix(".ld")
    script.write_text("\n".join(commands) + "\n", encoding="utf-8")
    output = obj.with_suffix(".elf")
    subprocess.run([ld, "-T", script, "-o", output, obj], check=True)
    return output.read_bytes()


def build(args, tmp):
    node = NODE.read_bytes()
    require(digest(node) == TARGET and digest(args.crate.read_bytes()) == CRATE, "input digest")
    text_va, target_text = section(node, ".text")
    ro_va, target_ro = section(node, ".rodata")
    with tarfile.open(args.crate, "r:gz") as crate:
        for name in ("lz4.c", "lz4.h"):
            (tmp / name).write_bytes(crate.extractfile("lz4-sys-1.9.4/liblz4/lib/" + name).read())
    obj = tmp / "lz4.o"
    subprocess.run([args.cc, "-O3", "-fPIC", "-ffunction-sections", "-fdata-sections",
                    "-c", tmp / "lz4.c", "-o", obj], check=True)
    image = obj.read_bytes()
    tables = {}
    for table in ("dec64table", "inc32table"):
        _, data = section(image, ".rodata." + table)
        where = target_ro.find(data)
        require(len(data) == 32 and where >= 0 and target_ro.find(data, where + 1) == -1,
                "missing or ambiguous table " + table)
        tables[table] = ro_va + where
    plt = subprocess.check_output([args.objdump, "-d", "-j", ".plt", NODE], text=True)
    imports = {}
    for symbol in IMPORTS:
        address, = re.findall(r"^([0-9a-f]+) <" + symbol + r"@plt>:", plt, re.M)
        imports[symbol] = int(address, 16)
    rows = [r for r in json.loads(CENSUS.read_bytes())["records"]
            if r["crate"] == "lz4-sys" and r["symbol"].startswith("LZ4_decompress_safe")]
    require(len(rows) == 5, "five census windows required")
    linked = link(obj, args.ld, imports, tables, rows)
    swapped = link(obj, args.ld, imports, dict(dec64table=tables["inc32table"], inc32table=tables["dec64table"]), rows)
    bad_import = link(obj, args.ld, dict(imports, memmove=imports["memcpy"]), tables, rows)
    records, code = [], bytearray()
    for row in rows:
        name = row["symbol"]
        _, original = section(image, ".text." + name)
        _, relocs = section(image, ".rela.text." + name)
        source_relas = [(offset, info & 0xffffffff, addend)
                        for offset, info, addend in struct.iter_unpack("<QQq", relocs)]
        require(source_relas == [(r["offset"], r["kind"], r["addend"]) for r in row["relocations"]],
                f"{name}: relocation provenance")
        require(digest(original) == row["source_body_sha256"], f"{name}: unlinked object")
        va, built = section(linked, "." + name)
        require(va == row["start"] and va + len(built) == row["end"], f"{name}: extent")
        target = target_text[va - text_va:row["end"] - text_va]
        require(digest(target) == row["target_body_sha256"] and target == built, f"{name}: raw linked bytes")
        _, wrong_table = section(swapped, "." + name)
        _, wrong_import = section(bad_import, "." + name)
        require(len(wrong_table) == len(wrong_import) == len(target) and
                wrong_table != target and wrong_import != target, f"{name}: corruption controls")
        records.append(dict(id=row["id"], symbol=name, start=va, end=row["end"], offset=len(code),
                            sha256=digest(built), relocation_count=len(source_relas),
                            before_raw_equal_bytes=sum(a == b for a,b in zip(original,target)),
                            swapped_table_mismatch_bytes=sum(a != b for a,b in zip(wrong_table,target)),
                            wrong_import_mismatch_bytes=sum(a != b for a,b in zip(wrong_import,target))))
        code.extend(built)
    report = dict(target_sha256=TARGET, crate_sha256=CRATE, source_sha256=digest((tmp / "lz4.c").read_bytes()),
                  header_sha256=digest((tmp / "lz4.h").read_bytes()), tables=tables, imports=imports, records=records)
    return {"linked-code.bin": bytes(code), "linked-comparison.json": (json.dumps(report, indent=2) + "\n").encode()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("crate", type=Path)
    parser.add_argument("--cc", required=True)
    parser.add_argument("--ld", required=True)
    parser.add_argument("--objdump", default="objdump")
    parser.add_argument("--output-dir", type=Path, help="Write results instead of checking retained output")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        outputs = build(args, Path(tmp))
    for filename, data in outputs.items():
        if args.output_dir:
            (args.output_dir / filename).write_bytes(data)
        else:
            require((PACKET / filename).read_bytes() == data, filename + " changed")
        print(f"{digest(data)}  {filename}")


if __name__ == "__main__":
    main()
