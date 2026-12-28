"""Resolve shared constant placement in one LZ4HC body; test nine other bodies."""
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
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
CRATE = "57d27b317e207b10f69f5e75494119e391a96f48861ae870d1da6edac98ca900"


def require(ok, message):
    if not ok:
        raise ValueError(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def section(image, name):
    row, = (r for r in sections(image) if r["name"] == name)
    return row["address"], image[row["offset"]:row["offset"] + row["size"]]


def aligned_hits(ro, base, data, alignment):
    hits = []
    offset = ro.find(data)
    while offset >= 0:
        if (base + offset) % alignment == 0:
            hits.append(base + offset)
        offset = ro.find(data, offset + 1)
    return hits


def load_records(packet):
    path = PACKET.parent / packet / "census.json"
    return {r["symbol"]: r for r in json.loads(path.read_bytes())["records"] if r["crate"] == "lz4-sys"}


def constant_bindings(obj, node, anchor):
    text_va, code = section(node, ".text")
    ro_va, ro = section(node, ".rodata")
    start, end = anchor["start"], anchor["end"]
    target = code[start - text_va:end - text_va]
    name = ".text." + anchor["symbol"]
    _, raw = section(obj, name)
    require(digest(raw) == anchor["source_body_sha256"] and digest(target) == anchor["target_body_sha256"],
            "placement witness hashes")
    _, rela = section(obj, ".rela" + name)
    _, strings = section(obj, ".strtab")
    _, symbols = section(obj, ".symtab")
    symbols = list(struct.iter_unpack("<IBBHQQ", symbols))
    source_sections = sections(obj)
    bindings = {}
    alternatives = {}
    for off, info, addend in struct.iter_unpack("<QQq", rela):
        i, _, _, index, symoffset, _ = symbols[info >> 32]
        label = strings[i:strings.index(b"\0", i)].decode()
        if not label.startswith(".LC"):
            continue
        require((info & 0xffffffff) == 2 and addend == -4, "unexpected constant relocation")
        sec_name = source_sections[index]["name"]
        require(sec_name == ".rodata.cst16", "expected 16-byte mergeable constant")
        _, constants = section(obj, sec_name)
        intra = symoffset % 16
        literal_start = symoffset - intra
        literal = constants[literal_start:literal_start + 16]
        address = start + off + struct.unpack_from("<i", target, off)[0] - addend
        hits = [v + intra for v in aligned_hits(ro, ro_va, literal, 16)]
        require(address in hits and bindings.get(label, address) == address,
                "inconsistent constant placement in witness")
        bindings[label] = address
        alternatives[label] = [v for v in hits if v != address]
    _, literal8 = section(obj, ".rodata.cst8")
    require(len(literal8) == 8, "expected a single 8-byte literal")
    bindings[".LC15"], = aligned_hits(ro, ro_va, literal8, 8)
    _, parameters = section(obj, ".rodata.clTable.0")
    table, = aligned_hits(ro, ro_va, parameters, 4)
    return bindings, alternatives[".LC1"][0], table


def link(tmp, ld, symbols, table, rows):
    commands = [f"{name} = {address:#x};" for name, address in sorted(symbols.items())]
    commands.extend(["SECTIONS {", f".clTable {table:#x} : {{ *(.rodata.clTable.0) }}"])
    for row in rows:
        name = row["symbol"]
        commands.append(f".{name} {row['start']:#x} : {{ *(.text.{name}) }}")
    commands.extend(["/DISCARD/ : { *(*) }", "}"])
    script = tmp / "link.ld"
    script.write_text("\n".join(commands) + "\n", encoding="utf-8")
    out = tmp / "linked.elf"
    subprocess.run([ld, "-T", script, tmp / "mergeable.o", "-o", out], check=True)
    return out.read_bytes()


def rebuild(args, tmp):
    node = NODE.read_bytes()
    require(digest(node) == TARGET and digest(args.crate.read_bytes()) == CRATE, "input hash changed")
    with tarfile.open(args.crate, "r:gz") as crate:
        for name in ("lz4.c", "lz4.h", "lz4hc.c", "lz4hc.h"):
            (tmp / name).write_bytes(crate.extractfile("lz4-sys-1.9.4/liblz4/lib/" + name).read())
    obj_path = tmp / "lz4hc.o"
    subprocess.run([args.cc, "-O3", "-fPIC", "-ffunction-sections", "-fdata-sections",
                    "-c", tmp / "lz4hc.c", "-o", obj_path], check=True)
    obj = obj_path.read_bytes()
    old = load_records("RE-002-node115-vendor-census")
    current = load_records("RE-002-node115-native-libs-wave2-census")
    anchor = current["LZ4HC_compress_optimal"]
    held_out = [r for r in current.values() if "HC" in r["symbol"] and r != anchor]
    held_out += [old[n] for n in ("LZ4_setCompressionLevel", "LZ4_createStreamHC", "LZ4_initStreamHC", "LZ4_resetStreamHC")]
    require(len(held_out) == 9, "expected nine held-out functions")
    literals, alternate_lc1, table = constant_bindings(obj, node, anchor)
    names = tmp / "constant-names"
    names.write_text("\n".join(sorted(literals)) + "\n", encoding="utf-8")
    subprocess.run([args.objcopy, "--globalize-symbols=" + str(names), obj_path, tmp / "mergeable.o"], check=True)
    promoted = (tmp / "mergeable.o").read_bytes()
    for r in [anchor] + held_out:
        code_name = ".text." + r["symbol"]
        require(section(obj, code_name)[1] == section(promoted, code_name)[1], "symbol promotion changed code")
    plt = subprocess.check_output([args.objdump, "-d", "-j", ".plt", NODE], text=True)
    imports = {}
    for symbol in ("__stack_chk_fail", "malloc", "calloc", "free", "memset", "memcpy"):
        va, = re.findall(r"^([0-9a-f]+) <" + symbol + r"@plt>:", plt, re.M)
        imports[symbol] = int(va, 16)
    symbols = dict(literals, **imports, LZ4_compressBound=old["LZ4_compressBound"]["start"])
    all_rows = [anchor] + held_out
    linked = link(tmp, args.ld, symbols, table, all_rows)
    wrong_lc1 = link(tmp, args.ld, {**symbols, ".LC1": alternate_lc1}, table, all_rows)
    wrong_memset = link(tmp, args.ld, {**symbols, "memset": imports["memcpy"]}, table, all_rows)
    text_va, text = section(node, ".text")
    records, code = [], bytearray()
    for r in held_out:
        name, start, end = r["symbol"], r["start"], r["end"]
        _, original = section(obj, ".text." + name)
        addr, built = section(linked, "." + name)
        target = text[start - text_va:end - text_va]
        require(digest(original) == r["source_body_sha256"], "unlinked code differs for " + name)
        require(addr == start and digest(target) == r["target_body_sha256"] and target == built,
                "held-out bytes disagree for " + name)
        mismatch = []
        for image in (wrong_lc1, wrong_memset):
            _, bad = section(image, "." + name)
            require(len(bad) == len(built), "negative extent")
            mismatch.append(sum(x != y for x, y in zip(bad, target)))
        records.append(dict(id=r.get("id", f"node115-vendor-{start:x}"), symbol=name, start=start, end=end,
                            offset=len(code), sha256=digest(built), before_raw_equal_bytes=sum(a == b for a,b in zip(original,target)),
                            source_relocations=len(r["relocations"]), other_lc1_mismatch_bytes=mismatch[0],
                            wrong_memset_mismatch_bytes=mismatch[1]))
        code.extend(built)
    require(sum(r["other_lc1_mismatch_bytes"] > 0 for r in records) == 2 and
            sum(r["wrong_memset_mismatch_bytes"] > 0 for r in records) >= 2, "controls failed")
    report = dict(target_sha256=TARGET, crate_sha256=CRATE, witness=anchor["id"], parameter_table=table,
                  constants=literals, alternate_lc1=alternate_lc1, imports=imports, records=records)
    return {"linked-code.bin": bytes(code), "linked-comparison.json": (json.dumps(report, indent=2) + "\n").encode()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("crate", type=Path)
    parser.add_argument("--cc", required=True)
    parser.add_argument("--ld", required=True)
    parser.add_argument("--objcopy", required=True)
    parser.add_argument("--objdump", default="objdump")
    parser.add_argument("--output-dir", type=Path, help="Write the outputs instead of checking this packet")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        outputs = rebuild(args, Path(tmp))
    for name, data in outputs.items():
        if args.output_dir:
            (args.output_dir / name).write_bytes(data)
        else:
            require((PACKET / name).read_bytes() == data, name + " changed")
        print(f"{digest(data)}  {name}")


if __name__ == "__main__":
    main()
