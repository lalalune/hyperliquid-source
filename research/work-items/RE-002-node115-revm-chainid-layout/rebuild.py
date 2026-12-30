"""RE-002 #3929. Compare revm compiler text with the five node 115 opcode tables."""
import argparse
import hashlib
import json
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from elf_index import sections
from fde_extents import fde_extents

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
LOCK = "f3690ea0fbb75c66db8f047a8ba7b8f23ac7edf1cc4d0189e752cb16e8511b39"
CONTROL = "c0f5306b2d43c4ca9fd23f88466e46fe0ecaf8cc00751235ddadeda44fb77aad"
WAVE = HERE.parent / "RE-002-node115-revm-alloy-wave18-census/harness"
TRIPLE = "x86_64-unknown-linux-gnu"
TABLES = {
    0x2B95830: [0x6441210, 0x6441F00],
    0x432D9A0: [0x6485EF8, 0x6486C60],
    0x5AE56E0: [0x649EEA0],
}
# The order is fixed by probe.rs. Each item names a separate published handler.
SLOTS = [(0x44, "difficulty"), (0x4A, "blob_basefee"), (0x43, "block_number"),
         (0x48, "basefee"), (0x46, "chainid"), (0x41, "coinbase"),
         (0x45, "gaslimit"), (0x4B, "slot_num"), (0x42, "timestamp")]


def require(condition, label):
    if not condition:
        raise ValueError(label)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def compile_probe(build, out):
    require(digest((WAVE / "Cargo.lock").read_bytes()) == LOCK, "Wave 18 lock")
    deps = build / TRIPLE / "release/deps"
    revm, = deps.glob("librevm-*.rlib")
    metadata = revm.with_name(revm.stem[3:] + ".d").read_text(encoding="utf-8")
    require("/revm-41.0.0/src/lib.rs" in metadata, "revm version")
    subprocess.run(["rustc", "+1.95.0", "--edition=2021", "-C", "opt-level=3",
                    "-C", "overflow-checks=yes", "--target", TRIPLE, "--emit=obj",
                    "--extern", f"revm={revm}", f"-Ldependency={deps}",
                    f"-Ldependency={build}/release/deps", "-o", out, HERE / "probe.rs"], check=True)


def compiler_sections(path):
    with path.open("rb") as obj:
        elf = ELFFile(obj)
        require(elf["e_type"] == "ET_REL" and elf["e_machine"] == "EM_X86_64", "object ABI")
        syms = elf.get_section_by_name(".symtab")
        relocs = {s["sh_info"]: s for s in elf.iter_sections() if s["sh_type"] == "SHT_RELA"}

        def read(slot, index, name):
            anchor, = syms.get_symbol_by_name(slot)
            rel = relocs[anchor["st_shndx"]]
            ref, = [r for r in rel.iter_relocations()
                    if r["r_offset"] == anchor["st_value"] + index * 8]
            require(ref["r_info_type"] == 1 and ref["r_addend"] == 0, "function pointer")
            dest = syms.get_symbol(ref["r_info_sym"])
            i = dest["st_shndx"]
            code = elf.get_section(i)
            sym, = [s for s in syms.iter_symbols()
                    if s["st_shndx"] == i and s["st_info"]["type"] == "STT_FUNC"]
            require(dest["st_value"] == sym["st_value"] == 0 and sym["st_size"] == code.data_size
                    and code["sh_flags"] & 4 and "revm_interpreter" in sym.name
                    and "block_info" + str(len(name)) + name in sym.name, "whole " + name)
            return code.data(), relocs[i].num_relocations() if i in relocs else 0

        block = {op: read("BLOCK", i, name) for i, (op, name) in enumerate(SLOTS)}
        require(block[0x46] == read("CHAIN_LAZY", 0, "chainid"), "array and direct selection")
        old, fields = read("CHAIN_CONTROL", 0, "chainid")
        require(fields == 0 and digest(old) == CONTROL, "historical control")
        require(block[0x46][1] == 0 and len(block[0x46][0]) == 76, "complete unrelocated text")
        return block, old


def comparison(block, old):
    # All candidate bytes and the control are already selected before reading the node.
    code = block[0x46][0]
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(digest(data) == TARGET, "target")
    sec = {s["name"]: s for s in sections(data)}
    text = sec[".text"]
    bias = text["offset"] - text["address"]
    rel = sec[".rela.dyn"]
    entries = struct.iter_unpack("<QQq", memoryview(data)[rel["offset"]:rel["offset"]+rel["size"]])
    pointers = {va: dest for va, kind, dest in entries if kind == 8}
    frames = {x["start"]: x for x in fde_extents(data)[1] if x["section"] == ".text"}
    records = []
    for start, bases in TABLES.items():
        require(sorted(va for va, dst in pointers.items() if dst == start)
                == [base + 8 * 0x46 for base in bases], "all relative references")
        neighbors = {}
        for op, name in SLOTS:
            dest, = {pointers[base + 8 * op] for base in bases}
            fde = frames[dest]
            raw = data[bias+dest:bias+fde["end"]]
            body, fields = block[op]
            neighbors[name] = dict(opcode=op, start=dest, end=fde["end"], fields=fields,
                                    compiler_length=len(body), compiler_sha256=digest(body),
                                    target_sha256=digest(raw), exact=body == raw)
            if op not in (0x42, 0x44):
                require(raw == body and fields == 0, "adjacent handler " + name)
            if op != 0x46:
                require(raw != code, "wrong-slot control")
        end = frames[start]["end"]
        target = data[bias+start:bias+end]
        require(code == target, "CHAINID text")
        diffs = [i for i in range(len(code)) if code[i] != old[i]]
        require(diffs == [24] and old[24] == 0x78 and code[24] == 0x58, "control displacement")
        for i in range(len(code)):
            changed = bytearray(code)
            changed[i] ^= 1
            require(changed != target, "byte flip")
        records.append(dict(start=start, end=end, fde=frames[start]["fde"], table_bases=bases,
                            source_offset=0, source_body_sha256=digest(code),
                            target_body_sha256=digest(target), relocations=[], byte_flips=len(code),
                            control_difference_offsets=diffs, handlers=neighbors))
    return dict(target_sha256=TARGET, lock_sha256=LOCK, probe_sha256=digest((HERE/"probe.rs").read_bytes()),
                control_sha256=digest(old), records=records)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build", type=Path, help="Wave 18 cargo target directory")
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        obj = Path(tmp) / "probe.o"
        compile_probe(args.build.resolve(), obj)
        block, old = compiler_sections(obj)
    result = comparison(block, old)
    outputs = {"bodies.bin": block[0x46][0], "control.bin": old,
               "records.json": (json.dumps(result, indent=2) + "\n").encode()}
    for name, data in outputs.items():
        if args.output_dir:
            args.output_dir.mkdir(exist_ok=True, parents=True)
            (args.output_dir / name).write_bytes(data)
        else:
            require((HERE / name).read_bytes() == data, name)
        print(digest(data), name)
    print(TARGET, "3 complete FDEs, 228/228 raw bytes, 5 tables, 0 code relocations")
    print("228 flipped bytes, 24 alternate handlers and 3 stock-layout controls rejected")


if __name__ == "__main__":
    main()
