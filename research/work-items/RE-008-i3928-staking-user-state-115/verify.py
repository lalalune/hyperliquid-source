"""Static Rust object to #115 user_states comparison. No linker or placement."""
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
         "-Ccodegen-units=16", "-Coverflow-checks=yes", "--emit=obj"]
NAME = "user_state"
START, END = 0x3C38A80, 0x3C38C81
RESERVE = "_ZN5alloc7raw_vec20RawVecInner$LT$A$GT$7reserve21do_reserve_and_handle17hf30ba46d8071e3c0E"
PLAN = [
    (0x43, 4, ".text._ZN3enc3map17h212f9ae84f2b1f9bE", 0x3D4F9A0),
    (0x5D, 4, ".text._ZN3enc5array17hcda99497602c046eE", 0x3D50540),
    (0xB8, 4, ".text._ZN3enc4uint17h2553fe421271083bE", 0x3D51450),
    (0x10B, 2, ".Lanon.6f0fdf5cb319805b4bc7296deb622e71.0", 0x459F78),
    (0x11E, 4, ".text._ZN3enc4time17h0fcedb9a8c396107E", 0x419A5C0),
    *((off, 4, RESERVE, 0x43BD910) for off in (0x17D, 0x1A4, 0x1C9, 0x1F0)),
]


def build(source):
    hits = []
    with tempfile.TemporaryDirectory() as td:
        folder = Path(td)
        (folder / "enc.rs").write_text(source)
        subprocess.run(["rustc", "+1.95.0", *FLAGS, "enc.rs"], cwd=folder, check=True)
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
    expected = {START: END - START, 0x3D2EAB0: 298, 0x418FB70: 2120, 0x3D4F9A0: 291,
                0x3D50540: 291, 0x3D51450: 901, 0x419A5C0: 172, 0x43BD910: 142}
    require(node.fdes(expected) == expected, "caller, writer and callee FDEs")
    for va, prefix, dest in [(0x3D2EACE, b"\x48\x8d\x05", 0x7B9CAF),
                             (0x3D2EBC9, b"\xe8", 0x418FB70), (0x419007B, b"\xe8", START)]:
        end = va + len(prefix) + 4
        require(node.read(va, len(prefix)) == prefix and
                end + struct.unpack("<i", node.read(end-4, 4))[0] == dest, "user_states xref")
    require(node.read(0x7B9CAF, 11) == b"user_states", "field name")
    require(node.read(0x459F78, 4) == b"Time", "Time name")
    return {hex(k): digest(node.read(k, v)) for k, v in expected.items()}


def compare(body, target, rels):
    require(len(body) == len(target) == END - START, "extent")
    require(rels == [(at, kind, -4, sym, b"Time" if kind == 2 else None)
                     for at, kind, sym, _ in PLAN], "exact object symbols, literal and RELA")
    masks, bindings = [], []
    for at, kind, sym, dest in PLAN:
        require(body[at:at+4] == bytes(4), "unplaced object field")
        prefix = b"\xe8" if kind == 4 else b"\x48\x8d\x15"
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
    source = (HERE / "enc.rs").read_text()
    binary, records = HERE / "body.bin", HERE / "records.json"
    if rebuild:
        print(subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip())
        print("rustc +1.95.0", *FLAGS, "enc.rs")
        body, rels = build(source)
        require((body, rels) == build(source), "repeat build")
    else:
        body = binary.read_bytes()
        rels = [(at, kind, -4, sym, b"Time" if kind == 2 else None) for at, kind, sym, _ in PLAN]
    target = node.read(START, END - START)
    row = compare(body, target, rels)
    report = dict(target_sha256=base.TARGET, source_sha256=digest(source.encode()),
                  flags=FLAGS, fde_sha256=witnesses, literal="Time", record=row)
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
    bad[3] = (*rels[3][:4], b"Timp")
    require(base.rejected(lambda: compare(body, target, bad)), "literal mutation")
    print("Rejected every target byte mutation, symbol substitution and literal corruption")
    if rebuild:
        for old, new in [("s.key(b'b')", "s.key(b'd')"), ("s.key(b'l')", "s.key(b'i')"),
                         ('time(s, "Time"', 'time(s, "Timp"'), ("let b = x.b;", "let b = !x.b;")]:
            require(source.count(old) == 1, old)
            changed, fields = build(source.replace(old, new))
            require(base.rejected(lambda: compare(changed, target, fields)), old)
            print("Rejected", old, "->", new, len(changed), digest(changed))
    if write:
        binary.write_bytes(body)
        records.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    require(binary.read_bytes() == body and json.loads(records.read_text()) == report, "saved evidence")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rebuild", action="store_true")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    verify(args.rebuild or args.write, args.write)
