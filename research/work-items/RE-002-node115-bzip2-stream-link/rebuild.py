"""Link bzip2's stream API with its real tables, checked FDEs, and callback VAs."""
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
from fde_extents import eh_frame_records

NODE = ROOT / "artifacts/node/115/hl-node"
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
CRATE = "225bff33b2141874fe80d71e07d6eec4f85c5c216453dd96388240f96e1acc14"
LIB = "bzip2-sys-0.1.13+1.0.8/bzip2-1.0.8"


def require(ok, message):
    if not ok:
        raise ValueError(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def section(image, name):
    row, = [r for r in sections(image) if r["name"] == name]
    return row["address"], image[row["offset"]:row["offset"] + row["size"]]


def callback_placements(obj, node, witness):
    name = ".text." + witness["symbol"]
    _, src = section(obj, name)
    text_va, text = section(node, ".text")
    target = text[witness["start"] - text_va:witness["end"] - text_va]
    require(digest(src) == witness["source_body_sha256"] and digest(target) == witness["target_body_sha256"],
            "wrong placement witness")
    _, rela = section(obj, ".rela" + name)
    _, symtab = section(obj, ".symtab")
    names = [r["name"] for r in sections(obj)]
    callbacks = {}
    for offset, info, addend in struct.iter_unpack("<QQq", rela):
        _, _, _, idx, _, _ = struct.unpack_from("<IBBHQQ", symtab, (info >> 32) * 24)
        sec_name = names[idx]
        if sec_name in (".text.default_bzalloc", ".text.default_bzfree"):
            require(info & 0xffffffff == 2 and addend == -4 and target[offset - 3:offset - 1] == b'\x48\x8d' and target[offset - 1] & 0xc7 == 5,
                    "expected RIP-relative LEA of callback section")
            callbacks[sec_name[6:]] = witness["start"] + offset + struct.unpack_from("<i", target, offset)[0] - addend
    require(len(callbacks) == 2, "missing callback witness")
    return callbacks


def link(args, tmp, functions, tables, syms):
    commands = [f"{name} = {va:#x};" for name, va in sorted(syms.items())]
    commands.append("SECTIONS {")
    commands.extend(f".{name} {va:#x} : {{ *(.text.{name}) }}" for name, va in functions.items())
    commands.extend(f".{name} {va:#x} : {{ *(.data.{name}) }}" for name, va in tables.items())
    commands.extend(("/DISCARD/ : { *(*) }", "}"))
    script = tmp / "link.ld"
    script.write_text("\n".join(commands) + "\n", encoding="utf-8")
    out = tmp / "stream.elf"
    subprocess.run([args.ld, "-pie", "-T", script, "-o", out, tmp / "bzlib.o", tmp / "crctable.o",
                    tmp / "randtable.o"], check=True)
    return out.read_bytes()


def build(args, tmp):
    node = NODE.read_bytes()
    require(digest(node) == TARGET and digest(args.crate.read_bytes()) == CRATE, "input hash mismatch")
    with tarfile.open(args.crate, "r:gz") as archive:
        for name in ("bzlib.c", "bzlib.h", "bzlib_private.h", "crctable.c", "randtable.c"):
            (tmp / name).write_bytes(archive.extractfile(LIB + "/" + name).read())
    for name in ("bzlib", "crctable", "randtable"):
        subprocess.run([args.cc, "-O3", "-fPIC", "-ffunction-sections", "-fdata-sections", "-DBZ_NO_STDIO",
                        "-D_FILE_OFFSET_BITS=64", "-I", tmp, "-c", tmp / (name + ".c"), "-o", tmp / (name + ".o")], check=True)
    obj = (tmp / "bzlib.o").read_bytes()
    census = PACKET.parent / "RE-002-node115-vendor-census/census.json"
    prior = {r["symbol"]: r for r in json.loads(census.read_bytes())["records"] if r["crate"] == "bzip2-sys"}
    witness = prior["BZ2_bzCompressInit"]
    functions = {name: r["start"] for name, r in prior.items() if r["member"].endswith("-bzlib.o") and r != witness}
    callbacks = callback_placements(obj, node, witness)
    functions.update(callbacks)
    text_va, text = section(node, ".text")
    data_va, target_data = section(node, ".data")
    tables, table_hashes = {}, {}
    for unit, name, size in (("crctable", "BZ2_crc32Table", 1024), ("randtable", "BZ2_rNums", 2048)):
        _, source = section((tmp / (unit + ".o")).read_bytes(), ".data." + name)
        offset = target_data.find(source)
        require(len(source) == size and offset >= 0 and node.count(source) == 1, name)
        tables[name] = data_va + offset
        table_hashes[name] = digest(source)
    syms = {s: prior[s]["start"] for s in ("BZ2_decompress", "BZ2_compressBlock")}
    plt = subprocess.check_output([args.objdump, "-d", "-j", ".plt", NODE], text=True)
    for symbol in ("malloc", "free"):
        va, = re.findall(r"^([0-9a-f]+) <" + symbol + r"@plt>:", plt, re.M)
        syms[symbol] = int(va, 16)
    good = link(args, tmp, functions, tables, syms)
    shifted = link(args, tmp, functions, {n: v + 4096 for n,v in tables.items()}, syms)
    swapped = link(args, tmp, functions, tables, {**syms, "malloc": syms["free"], "free": syms["malloc"]})
    _, fdes = eh_frame_records(node)
    fdes = {r["start"]:r for r in fdes if r["start"] in functions.values()}
    code, records = bytearray(), []
    for name, start in sorted(functions.items(), key=lambda kv: kv[1]):
        fde = fdes[start]
        end = fde["end"]
        target = text[start - text_va:end - text_va]
        addr, linked = section(good, "." + name)
        _, raw = section(obj, ".text." + name)
        require(addr == start and len(raw) == len(linked) and linked == target, "full FDE mismatch: " + name)
        if name in prior:
            r = prior[name]
            require(digest(target) == r["target_body_sha256"] and digest(raw) == r["source_body_sha256"], name)
        _, a = section(shifted, "." + name)
        _, b = section(swapped, "." + name)
        require(len(a) == len(b) == len(target), "control extent changed")
        records.append(dict(id=(f"node115-bzip2-{name.replace('_','-')}" if name in callbacks else f"node115-vendor-{start:x}"),
                            symbol=name, start=start, end=end, offset=len(code), fde=fde["fde"], sha256=digest(linked),
                            previously_registered=name in prior, before_raw_equal_bytes=sum(x == y for x,y in zip(raw,target)),
                            table_shift_mismatch_bytes=sum(x != y for x,y in zip(a,target)),
                            import_swap_mismatch_bytes=sum(x != y for x,y in zip(b,target))))
        code.extend(linked)
    require({r["symbol"] for r in records if r["table_shift_mismatch_bytes"]} ==
            {"add_pair_to_block","handle_compress.isra.0","BZ2_bzDecompress"}, "table-shift controls")
    require({r["symbol"] for r in records if r["import_swap_mismatch_bytes"]} == set(callbacks), "callback controls")
    report = dict(target_sha256=TARGET, crate_sha256=CRATE, witness=witness["symbol"], callbacks=callbacks,
                  external_symbols=syms, tables=tables, table_sha256=table_hashes, records=records)
    return {"linked-code.bin": bytes(code), "linked-comparison.json": (json.dumps(report, indent=2) + "\n").encode()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("crate", type=Path)
    parser.add_argument("--cc", required=True)
    parser.add_argument("--ld", required=True)
    parser.add_argument("--objdump", default="objdump")
    parser.add_argument("--output-dir", type=Path, help="Write instead of checking the retained outputs")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as work:
        outputs = build(args, Path(work))
    for name, data in outputs.items():
        if args.output_dir:
            (args.output_dir / name).write_bytes(data)
        else:
            require((PACKET / name).read_bytes() == data, name + " changed")
        print(f"{digest(data)}  {name}")


if __name__ == "__main__":
    main()
