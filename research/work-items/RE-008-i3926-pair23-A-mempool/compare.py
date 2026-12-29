"""Compare the complete #115 broadcaster FDE against a Rust layout witness."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

import capstone
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(Path.cwd() / "tools"))
import byte_progress
import x86_115 as x

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START, END = 0x57BBFD0, 0x57BC24C
MEMCMP, CHECK = 0x64DFB50, 0x64E8688
FLAGS = ["rustc", "+1.95.0", "--edition=2021", "--target", "x86_64-unknown-linux-gnu",
         "--crate-type=lib", "-C", "relocation-model=pie", "-C", "opt-level=3",
         "-C", "overflow-checks=true", "-C", "codegen-units=1", "--emit=obj"]


def require(condition, what):
    if not condition:
        raise ValueError(what)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def build(path):
    subprocess.run(FLAGS + ["-o", str(path), "admission.rs"], cwd=HERE, check=True)
    with path.open("rb") as handle:
        obj = ELFFile(handle)
        symbols = obj.get_section_by_name(".symtab")
        (symbol,) = (s for s in symbols.iter_symbols()
                     if s["st_info"]["type"] == "STT_FUNC" and "5check" in s.name)
        text = obj.get_section(symbol["st_shndx"])
        require(symbol["st_value"] == 0 and symbol["st_size"] == text.data_size == END-START,
                "full STT_FUNC extent")
        rela = obj.get_section_by_name(".rela" + text.name)
        rels = []
        for r in rela.iter_relocations():
            name = symbols.get_symbol(r["r_info_sym"]).name
            require((name, r["r_info_type"], r["r_addend"]) == ("memcmp", 9, -4), "GOTPCREL")
            rels.append(dict(offset=r["r_offset"], width=4, type=9, symbol=name, addend=-4))
        require([r["offset"] for r in rels] == [0x84, 0x142], "memcmp fields")
        return digest(path.read_bytes()), symbol.name, text.data(), rels


def linked(source, rels, slot=MEMCMP):
    result = bytearray(source)
    for r in rels:
        off = r["offset"]
        require(result[off:off + 4] == bytes(4), "nonzero relocation operand")
        struct.pack_into("<i", result, off, slot + r["addend"] - (START + off))
    return result


def compare(image):
    require(image.exact_fde(START) == (START, END), "target FDE")
    offset = image.offset(START)
    target = image.blob[offset:offset + END - START]
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        a, b = (build(Path(tmp).resolve() / name) for name in ("a.o", "b.o"))
    require(a == b, "independent builds")
    obj_sha, symbol, source, rels = a
    slots = {va: (kind, addend, index) for va, kind, addend, index in image.relocations()
             if va in (CHECK, MEMCMP)}
    require(slots[CHECK] == (8, START, 0), "R_X86_64_RELATIVE for check")
    require(slots[MEMCMP][:2] == (6, 0), "R_X86_64_GLOB_DAT")
    with x.BINARY.open("rb") as f:
        sym = ELFFile(f).get_section_by_name(".dynsym").get_symbol(slots[MEMCMP][2])
        require(sym.name == "memcmp" and sym["st_shndx"] == "SHN_UNDEF", "import")
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    callers = []
    for pc in (0x2E1AD86, 0x2E081F9, 0x2DD447C):
        start, end = image.fde(pc)
        at = image.offset(start)
        instructions = {r.address: r for r in decoder.disasm(image.blob[at:at + end - start], start)}
        call = instructions[pc]
        require(call.bytes[:2] == b"\xff\x15" and
                pc + 6 + int.from_bytes(call.bytes[2:], "little", signed=True) == CHECK,
                "caller slot")
        callers.append(dict(start=start, end=end, pc=pc, raw=call.bytes.hex()))
    result = byte_progress.compare(source, target, rels)
    require(result["raw_equal_bytes"] == 630 and result["relocation_qualified"], "raw comparison")
    bound = linked(source, rels)
    require(bound == target, "all linked operands")
    require(linked(source, rels, MEMCMP+8) != target, "wrong memcmp slot")
    for i in range(len(target)):
        mutant = bytearray(target)
        mutant[i] ^= 1
        require(bound != mutant, f"missed target byte {i}")
        masked = any(r["offset"] <= i < r["offset"] + 4 for r in rels)
        require(byte_progress.compare(source, mutant, rels)["relocation_qualified"] == masked,
                f"wrong mask {i}")
    return source, dict(
        target_sha256=SHA, start=START, end=END, target_body_sha256=digest(target),
        source_body_sha256=digest(source), source_sha256=digest((HERE / "admission.rs").read_bytes()),
        symbol=symbol, object_sha256=obj_sha, builds=2, command=FLAGS,
        comparison=result, relocations=rels, memcmp_slot=MEMCMP, caller_slot=CHECK,
        callers=callers, bound_equal_bytes=len(bound), target_mutations_detected=len(bound),
        incorrect_import_slot_detected=True)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    print(" ".join(FLAGS), "-o <temporary>.o admission.rs")
    source, report = compare(x.load_image(expected=SHA))
    for filename, data in (("rebuilt.hex", source.hex() + "\n"),
                           ("comparison.json", json.dumps(report, indent=2) + "\n")):
        if args.write:
            (HERE / filename).write_text(data, encoding="utf-8")
        require((HERE / filename).read_text(encoding="utf-8") == data, f"drift: {filename}")
    print(json.dumps(report, sort_keys=True))


if __name__ == "__main__":
    main()
