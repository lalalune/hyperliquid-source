"""Build the libbzip2 block decoder using evidence outside its target instructions."""
import argparse
from collections import defaultdict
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
LIB = "bzip2-sys-0.1.13+1.0.8/bzip2-1.0.8"
CRATE = "225bff33b2141874fe80d71e07d6eec4f85c5c216453dd96388240f96e1acc14"
SWITCH = ".rodata.BZ2_decompress"
CODE = ".text.BZ2_decompress"


def digest(data):
    return hashlib.sha256(data).hexdigest()


def require(ok, message):
    if not ok:
        raise ValueError(message)


def section(image, name):
    row, = [r for r in sections(image) if r["name"] == name]
    return row["address"], image[row["offset"]:row["offset"] + row["size"]]


def symbols(image):
    names = [r["name"] for r in sections(image)]
    _, strs = section(image, ".strtab")
    _, symtab = section(image, ".symtab")
    result = []
    for p, _, _, idx, value, size in struct.iter_unpack("<IBBHQQ", symtab):
        name = strs[p:strs.index(b"\0", p)].decode()
        result.append((name, names[idx] if idx < len(names) else None, value))
    return result


def relocs(image, name):
    _, rel = section(image, ".rela" + name)
    syms = symbols(image)
    return [(off, info & 0xffffffff, syms[info >> 32], add)
            for off, info, add in struct.iter_unpack("<QQq", rel)]


def hits(section_data, literal, align):
    base, data = section_data
    found = []
    i = data.find(literal)
    while i >= 0:
        if (base + i) % align == 0:
            found.append(base + i)
        i = data.find(literal, i + 1)
    return found


def witness(obj, row, target_text, ro):
    name = ".text." + row["symbol"]
    start, end = row["start"], row["end"]
    va, text = target_text
    target = text[start - va:end - va]
    require(digest(target) == row["target_body_sha256"] and
            digest(section(obj, name)[1]) == row["source_body_sha256"], "compressor provenance")
    literal_vas = defaultdict(set)
    internal_error = set()
    for off, kind, (symbol, sect, offset), addend in relocs(obj, name):
        dest = start + off + struct.unpack_from("<i", target, off)[0] - addend
        if symbol == "bz_internal_error":
            require(kind == 4 and addend == -4 and target[off - 1] == 0xe8, "unexpected error call")
            internal_error.add(dest)
        elif sect == ".rodata.cst16" and offset % 16 == 0 and symbol.startswith(".LC"):
            require(kind == 2 and addend == -4, "unexpected vector reference")
            literal = section(obj, sect)[1][offset:offset + 16]
            require(dest in hits(ro, literal, 16), "compressor constant does not match source")
            literal_vas[literal].add((dest, start + off))
    error_va, = internal_error
    return error_va, literal_vas


def locate_switch(obj, ro, start):
    """Match all 40 compiler PC32 table cells, without reading the decoder's table operand."""
    rel = relocs(obj, SWITCH)
    raw = section(obj, SWITCH)[1]
    require(len(raw) == 160 and not any(raw) and
            [p for p, _, _, _ in rel] == list(range(0, len(raw), 4)), "switch table extent")
    case_targets = []
    for pos, typ, (_, sec_name, value), addend in rel:
        require(typ == 2 and sec_name == CODE and value == 0, "switch target relocation")
        case_targets.append(start + addend - pos)
    ro_va, data = ro
    candidates = []
    for i in range(0, len(data) - len(raw) + 1, 4):
        va = ro_va + i
        if va + struct.unpack_from("<i", data, i)[0] == case_targets[0]:
            if all(va + delta == addr for delta, addr in
                   zip(struct.unpack_from("<40i", data, i), case_targets)):
                candidates.append(va)
    address, = candidates
    return address


def link(args, tmp, externals, code_va, switch_va, random_va):
    commands = [f"{symbol} = {va:#x};" for symbol, va in sorted(externals.items())]
    commands.extend(("SECTIONS {",
                     f".switch {switch_va:#x} : {{ *({SWITCH}) }}",
                     f".code {code_va:#x} : {{ *({CODE}) }}",
                     f".random {random_va:#x} : {{ *(.data.BZ2_rNums) }}",
                     "/DISCARD/ : { *(*) }", "}"))
    script = tmp / "decoder.ld"
    script.write_text("\n".join(commands) + "\n", encoding="utf-8")
    out = tmp / "linked.elf"
    subprocess.run([args.ld, "-pie", "-T", script, "-o", out,
                    tmp / "decoder.globals.o", tmp / "randtable.o"], check=True)
    image = out.read_bytes()
    va, code = section(image, ".code")
    table_va, table = section(image, ".switch")
    require(va == code_va and table_va == switch_va, "unexpected linker placement")
    return code, table


def build(args, tmp):
    node = NODE.read_bytes()
    require(digest(node) == TARGET and digest(args.crate.read_bytes()) == CRATE, "input digest")
    with tarfile.open(args.crate, "r:gz") as archive:
        for filename in ("compress.c", "decompress.c", "randtable.c", "bzlib.h", "bzlib_private.h"):
            (tmp / filename).write_bytes(archive.extractfile(LIB + "/" + filename).read())
    for unit in ("compress", "decompress", "randtable"):
        subprocess.run([args.cc, "-O3", "-fPIC", "-ffunction-sections", "-fdata-sections",
                        "-DBZ_NO_STDIO", "-D_FILE_OFFSET_BITS=64", "-c", tmp / (unit + ".c"),
                        "-o", tmp / (unit + ".o")], check=True)
    census = PACKET.parent / "RE-002-node115-vendor-census/census.json"
    prior = {r["symbol"]:r for r in json.loads(census.read_bytes())["records"] if r["crate"] == "bzip2-sys"}
    row = prior["BZ2_decompress"]
    start, end = row["start"], row["end"]
    text_va, text = section(node, ".text")
    ro = section(node, ".rodata")
    witness_va, observed = witness((tmp / "compress.o").read_bytes(), prior["BZ2_compressBlock"], (text_va, text), ro)
    obj = (tmp / "decompress.o").read_bytes()
    raw = section(obj, CODE)[1]
    require(digest(raw) == row["source_body_sha256"], "decoder input object")
    switch_va = locate_switch(obj, ro, start)
    random_data = section((tmp / "randtable.o").read_bytes(), ".data.BZ2_rNums")[1]
    require(len(random_data) == 2048 and node.count(random_data) == 1, "randomization table")
    random_va, = hits(section(node, ".data"), random_data, 4)
    externals = {name:prior[name]["start"] for name in ("BZ2_indexIntoF", "BZ2_hbCreateDecodeTables")}
    externals["bz_internal_error"] = witness_va
    plt = subprocess.check_output([args.objdump, "-d", "-j", ".plt", NODE], text=True)
    for symbol in ("memmove", "__stack_chk_fail"):
        address, = re.findall(r"^([0-9a-f]+) <" + symbol + r"@plt>:", plt, re.M)
        externals[symbol] = int(address, 16)
    constants = {}
    for name, sec_name, offset in symbols(obj):
        if sec_name != ".rodata.cst16" or not name.startswith(".LC"):
            continue
        literal = section(obj, sec_name)[1][offset:offset + 16]
        choices = hits(ro, literal, 16)
        sources = sorted(observed[literal])
        if len(choices) == 1:
            dest, = choices
        else:
            dest, = {v for v, _ in sources}
        require(dest in choices, "constant binding missing for " + name)
        externals[name] = dest
        constants[name] = dict(va=dest, candidates=len(choices), sha256=digest(literal),
                               witness_fields=[site for v, site in sources if v == dest])
        if name == ".LC1":
            alternate = next(v for v in choices if v != dest)
    require(len(constants) == 22, "expected 22 vector constants")
    names = tmp / "names"
    names.write_text("\n".join(constants) + "\n", encoding="utf-8")
    promoted = tmp / "decoder.globals.o"
    subprocess.run([args.objcopy, "--globalize-symbols=" + str(names), tmp / "decompress.o", promoted], check=True)
    require(section(promoted.read_bytes(), CODE)[1] == raw, "symbol promotion changed source code")
    fields = [(off, kind, addend) for off, kind, _, addend in relocs(obj, CODE)]
    require(fields == [(r["offset"], r["kind"], r["addend"]) for r in row["relocations"]], "relocation identity")
    linked, table = link(args, tmp, externals, start, switch_va, random_va)
    bad_slot, _ = link(args, tmp, {**externals, ".LC1":alternate}, start, switch_va, random_va)
    bad_jump, relocated_table = link(args, tmp, externals, start, switch_va + 4, random_va)
    target = text[start - text_va:end - text_va]
    matched_table = ro[1][switch_va - ro[0]:switch_va - ro[0] + len(table)]
    _, frames = eh_frame_records(node)
    fde, = [r for r in frames if r["start"] == start and r["end"] == end]
    require(linked == target and digest(target) == row["target_body_sha256"] and table == matched_table,
            "complete decoder or jump-table mismatch")
    require(len(bad_slot) == len(bad_jump) == len(linked) and bad_slot != linked and bad_jump != linked,
            "wrong placements must fail")
    wrong_entries = sum(x != y for x, y in zip(struct.unpack("<40i", relocated_table), struct.unpack("<40i", table)))
    require(wrong_entries == 40, "every relocated switch entry should change")
    record = dict(id=f"node115-vendor-{start:x}", symbol=row["symbol"], start=start, end=end, offset=0,
                  sha256=digest(linked), before_raw_equal_bytes=sum(a == b for a,b in zip(raw,target)),
                  fde=fde["fde"], jump_table_va=switch_va, jump_table_sha256=digest(table),
                  random_table_va=random_va, constants=constants, external_functions={k:v for k,v in externals.items()
                                                                                   if k not in constants},
                  wrong_slot_va=alternate, wrong_slot_differences=[i for i,(a,b) in enumerate(zip(bad_slot,target)) if a!=b],
                  wrong_jump_differences=[i for i,(a,b) in enumerate(zip(bad_jump,target)) if a!=b],
                  wrong_jump_entries=wrong_entries)
    result = dict(target_sha256=TARGET, crate_sha256=CRATE, records=[record])
    return {"linked-code.bin":linked, "linked-switch.bin":table,
            "linked-comparison.json":(json.dumps(result,indent=2) + "\n").encode()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("crate", type=Path)
    parser.add_argument("--cc", required=True)
    parser.add_argument("--ld", required=True)
    parser.add_argument("--objcopy", required=True)
    parser.add_argument("--objdump", default="objdump")
    parser.add_argument("--output-dir", type=Path, help="write instead of checking the retained outputs")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        outputs = build(args, Path(tmp))
    for name, data in outputs.items():
        if args.output_dir:
            (args.output_dir / name).write_bytes(data)
        else:
            require((PACKET / name).read_bytes() == data, name + " changed")
        print(f"{digest(data)}  {name}")


if __name__ == "__main__":
    main()
