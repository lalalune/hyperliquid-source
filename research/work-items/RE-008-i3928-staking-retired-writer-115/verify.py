"""Static Rust object to #115 retired_signers comparison. No linker or placement."""
import argparse
import importlib.util
import json
from pathlib import Path
import struct
import subprocess
import tempfile

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    "staking_batch1", HERE.parent / "RE-008-node115-staking-identity-batch-1/verify.py")
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)
require, digest = base.require, base.digest
FLAGS = ["--edition=2021", "--crate-type=rlib", "-Copt-level=3",
         "-Ccodegen-units=16", "-Coverflow-checks=yes", "-Cllvm-args=-memdep-block-scan-limit=10", "--emit=obj"]
NAME = "retired"
START, END = 0x3C390C0, 0x3C392E4
RESERVE = "_ZN5alloc7raw_vec20RawVecInner$LT$A$GT$7reserve21do_reserve_and_handle17hf30ba46d8071e3c0E"
PLAN = [
    (0xB8, 9, "hex", 0x64E4D08),
    (0xC3, 4, ".text._ZN3enc6string17h573a14ca1a1d557eE", 0x41C6610),
    (0x103, 2, ".Lanon.a5597e8979d5ae6e4c58a4bc14cefd05.1", 0x454310),
    (0x11D, 4, ".text._ZN3enc4uint17h2553fe421271083bE", 0x3D51450),
    *((off, 4, RESERVE, 0x43BD910) for off in (0x175, 0x199, 0x1C7, 0x1EF, 0x213)),
]


def build(source, flags=FLAGS):
    hits = []
    with tempfile.TemporaryDirectory() as td:
        folder = Path(td)
        (folder / "enc.rs").write_text(source, encoding="utf-8")
        subprocess.run(["rustc", "+1.95.0", *flags, "enc.rs"], cwd=folder, check=True)
        for obj in folder.glob("*.o"):
            with obj.open("rb") as f:
                elf = ELFFile(f)
                section = elf.get_section_by_name(".text." + NAME)
                if section is None:
                    continue
                symbols = elf.get_section_by_name(".symtab")
                fn, = symbols.get_symbol_by_name(NAME)
                require(fn["st_info"].type == "STT_FUNC" and fn["st_value"] == 0
                        and fn["st_size"] == section.data_size
                        and elf.get_section(fn["st_shndx"]).name == section.name, "whole symbol")
                rels = []
                for rela in elf.iter_sections():
                    if rela["sh_type"] != "SHT_RELA" or elf.get_section(rela["sh_info"]).name != section.name:
                        continue
                    for r in rela.iter_relocations():
                        sym = symbols.get_symbol(r["r_info_sym"])
                        name = sym.name
                        literal = None
                        if sym["st_info"].type == "STT_SECTION":
                            require(sym["st_value"] == 0, "section base")
                            name = elf.get_section(sym["st_shndx"]).name
                        if r["r_info_type"] == 2:
                            data = elf.get_section(sym["st_shndx"]).data()
                            start = sym["st_value"]
                            literal = data[start:start + sym["st_size"]]
                        rels.append((r["r_offset"], r["r_info_type"], r["r_addend"], name, literal))
                hits.append((section.data(), sorted(rels)))
    require(len(hits) == 1, "unique definition")
    return hits[0]


def check_node(node):
    expected = {START: END - START, 0x3D32C00: 286, 0x412C6C0: 2120, 0x41C6610: 532,
                0x3D51450: 901, 0x2EABB50: 398, 0x43BD910: 142}
    require(node.fdes(expected) == expected, "caller, writer and callee FDEs")
    require(node.relative(0x64E4D08) == 0x2EABB50, "to_hex_raw GOT")
    for va, prefix, dest in [(0x3D32C1E, b"\x48\x8d\x05", 0x7BA078),
                             (0x3D32D0D, b"\xe8", 0x412C6C0), (0x412CBCB, b"\xe8", START)]:
        end = va + len(prefix) + 4
        require(node.read(va, len(prefix)) == prefix and
                end + struct.unpack("<i", node.read(end-4, 4))[0] == dest, "retired_signers xref")
    require(node.read(0x7BA078, 15) == b"retired_signers", "field name")
    require(node.read(0x454310, 16) == b"last_epoch_round", "last_epoch_round name")
    return {hex(k): digest(node.read(k, v)) for k, v in expected.items()}


def compare(body, target, rels):
    require(len(body) == len(target) == END - START, "extent")
    require(rels == [(at, kind, -4, sym, b"last_epoch_round" if kind == 2 else None)
                     for at, kind, sym, _ in PLAN], "exact object symbols, literal and RELA")
    masks, bindings = [], []
    for at, kind, sym, dest in PLAN:
        require(body[at:at+4] == bytes(4), "unplaced object field")
        prefix = {4: b"\xe8", 2: b"\x0f\x10\x05", 9: b"\xff\x15"}[kind]
        require(target[at-len(prefix):at] == prefix, "instruction")
        actual = START + at + 4 + struct.unpack_from("<i", target, at)[0]
        require(actual == dest, "destination")
        masks.append(dict(offset=at, kind=kind, width=4, addend=-4))
        bindings.append(dict(offset=at, symbol=sym, destination=hex(actual)))
    require(len(set((sym, dest) for _, _, sym, dest in PLAN)) ==
            len(set(r[2] for r in PLAN)) == len(set(r[3] for r in PLAN)), "one-to-one bindings")
    result = base.compare(body, target, masks)
    require(result["relocation_qualified"], "non-relocation difference")
    return dict(name=NAME, start=START, end=END, source_body_sha256=digest(body),
                target_body_sha256=digest(target), bindings=bindings, relocations=masks,
                comparison=result)


def verify(rebuild, write=False):
    node = base.Node()
    witnesses = check_node(node)
    print(HERE.name, "Linux x86-64 #115", base.TARGET)
    source = (HERE / "enc.rs").read_text(encoding="utf-8")
    binary, records = HERE / "body.bin", HERE / "records.json"
    if rebuild:
        print(subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip())
        print("rustc +1.95.0", *FLAGS, "enc.rs")
        body, rels = build(source)
        require((body, rels) == build(source), "repeat build")
    else:
        body = binary.read_bytes()
        rels = [(at, kind, -4, sym, b"last_epoch_round" if kind == 2 else None) for at, kind, sym, _ in PLAN]
    target = node.read(START, END - START)
    row = compare(body, target, rels)
    report = dict(target_sha256=base.TARGET, source_sha256=digest(source.encode()),
                  flags=FLAGS, fde_sha256=witnesses, literal="last_epoch_round", record=row)
    print(json.dumps(row, sort_keys=True))
    for i in range(len(target)):
        bad = bytearray(target)
        bad[i] ^= 1
        require(base.rejected(lambda: compare(body, bytes(bad), rels)), f"mutation {i}")
    for i in range(len(rels)):
        bad = rels.copy()
        bad[i] = (*rels[i][:3], rels[int(i == 0)][3], rels[i][4])
        require(base.rejected(lambda: compare(body, target, bad)), "symbol mutation")
    bad = rels.copy()
    bad[2] = (*rels[2][:4], b"last_epoch_rounD")
    require(base.rejected(lambda: compare(body, target, bad)), "literal mutation")
    print("Rejected every target byte mutation, symbol substitution and literal corruption")
    if rebuild:
        default, fields = build(source, [f for f in FLAGS if not f.startswith("-Cllvm-args")])
        require(base.rejected(lambda: compare(default, target, fields)), "default scan limit")
        print("Rejected default LLVM scan limit", len(default), digest(default))
        for old, new in [('"validator"', '"validatoR"'), ('"last_epoch_round"', '"last_epoch_rounD"'),
                         ("0x82", "0x83"), ("hex(&mut buf, v, false)", "hex(&mut buf, v, true)")]:
            code, tests = source.split("#[cfg(test)]", 1)
            require(code.count(old) == 1, old)
            changed, fields = build(code.replace(old, new) + "#[cfg(test)]" + tests)
            require(base.rejected(lambda: compare(changed, target, fields)), old)
            print("Rejected", old, "->", new, len(changed), digest(changed))
    if write:
        binary.write_bytes(body)
        records.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    require(binary.read_bytes() == body and json.loads(records.read_text(encoding="utf-8")) == report, "saved evidence")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rebuild", action="store_true")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    verify(args.rebuild or args.write, args.write)
