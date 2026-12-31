"""Static Rust object to #115 validator_to_state comparison. No linker or placement."""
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
         "-Ccodegen-units=1", "-Coverflow-checks=yes", "--emit=obj"]
NAME = "validator_borrowed"
START, END, CALL = 0x3C397B0, 0x3C399DF, 0x418CCC2
CALLEES = {0x3D4F6D0: 713, 0x3D50270: 713, 0x41C6110: 1270, 0x41A0380: 172, 0x43BD550: 233}
LITERALS = {0x7BBE9B: b"register_time", 0x7BBEA8: b"last_signer_change_time",
            0x7BBEBF: b"delegations_blocked", 0x459F78: b"Time"}
ANON = ".Lanon.9994354ab653f2c6a1a8728bcda3fc52."
TIME = ".text._ZN3enc4time17h695a8cb93d453da1E"
STRING = ".text._ZN3enc6string17he53726c16b43ff79E"
MARKER = ".text._ZN3enc6marker17h85af89a00bd20305E"
RAW = ".text.unlikely._ZN5alloc7raw_vec20RawVecInner$LT$A$GT$"
RESERVE = RAW + "7reserve21do_reserve_and_handle17hf30ba46d8071e3c0E"
PLAN = [
    (0x33, 4, ".text._ZN3enc3map17h2d5ba3ec7e10ad18E", 0x3D4F6D0),
    (0x62, 4, ".text._ZN3enc5array17hfbe60f463c215991E", 0x3D50270),
    (0x7A, 2, ".rodata." + ANON + "2", 0x7BBE9B),
    (0x87, 4, STRING, 0x41C6110),
    (0x98, 2, ANON + "1", 0x459F78),
    (0xAB, 4, TIME, 0x41A0380),
    (0xC7, 2, ".rodata." + ANON + "0", 0x7BBEA8),
    (0xD4, 4, STRING, 0x41C6110),
    (0xE9, 2, ANON + "1", 0x459F78),
    (0xF9, 4, TIME, 0x41A0380),
    (0x112, 2, ".rodata." + ANON + "3", 0x7BBEBF),
    (0x11F, 4, STRING, 0x41C6110),
    (0x148, 4, MARKER, 0x3D52310),
    (0x1CA, 4, RAW + "11finish_grow17h653b350b33bdf2f3E", 0x43BD550),
    (0x21F, 4, RESERVE, 0x43BD910),
]
VARIANTS = [("s.begin(3)", "s.begin(2)"), ("&x.changed", "&x.registered"),
            ('"register_time"', '"register_timE"'), ("0xc2 |", "0xc0 |"),
            ("WriteError::Header", "WriteError::Data")]


def build(source, name_of_function, flags):
    hits = []
    with tempfile.TemporaryDirectory() as td:
        folder = Path(td)
        (folder / "enc.rs").write_text(source)
        subprocess.run(["rustc", "+1.95.0", *flags, "enc.rs"], cwd=folder, check=True)
        for obj in folder.glob("*.o"):
            with obj.open("rb") as f:
                elf = ELFFile(f)
                section = elf.get_section_by_name(".text." + name_of_function)
                if section is None:
                    continue
                symbols = elf.get_section_by_name(".symtab")
                fn, = symbols.get_symbol_by_name(name_of_function)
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
                            literal = data if sym["st_info"].type == "STT_SECTION" else data[start:start + sym["st_size"]]
                        rels.append((r["r_offset"], r["r_info_type"], r["r_addend"], name, literal))
                hits.append((section.data(), sorted(rels)))
    require(len(hits) == 1, "unique definition")
    return hits[0]


def check_node(node, spec):
    expected = {spec.START: spec.END - spec.START, 0x3D35EF0: 298, 0x418C940: 2120,
                0x3D52310: 78, 0x43BD910: 142, **spec.CALLEES}
    require(node.fdes(expected) == expected, "caller, writer and callee FDEs")
    for va, prefix, dest in [(0x3D35F0E, b"\x48\x8d\x05", 0x7BA13F),
                             (0x3D35F26, b"\xe8", 0x41C6110),
                             (0x3D36009, b"\xe8", 0x418C940), (spec.CALL, b"\xe8", spec.START)]:
        end = va + len(prefix) + 4
        require(node.read(va, len(prefix)) == prefix and
                end + struct.unpack("<i", node.read(end-4, 4))[0] == dest, "validator_to_state xref")
    require(node.read(0x7BA13F, 18) == b"validator_to_state", "field name")
    for addr, value in LITERALS.items():
        require(node.read(addr, len(value)) == value, "target literal")
    return {hex(k): digest(node.read(k, v)) for k, v in expected.items()}


def expected_rels(spec):
    return [(at, kind, -4, sym, LITERALS.get(dest)) for at, kind, sym, dest in spec.PLAN]


def compare(spec, body, target, rels):
    require(len(body) == len(target) == spec.END - spec.START, "extent")
    require(rels == expected_rels(spec), "exact object symbols, literals and RELA")
    masks, bindings = [], []
    for at, kind, sym, dest in spec.PLAN:
        require(body[at:at+4] == bytes(4), "unplaced object field")
        if kind == 4:
            prefix = b"\xe8"
        elif dest == 0x459F78:
            prefix = b"\x48\x8d\x15"
        else:
            prefix = spec.KEY_PREFIX
        require(target[at-len(prefix):at] == prefix, "instruction")
        actual = spec.START + at + 4 + struct.unpack_from("<i", target, at)[0]
        require(actual == dest, "destination")
        masks.append(dict(offset=at, kind=kind, width=4, addend=-4))
        bindings.append(dict(offset=at, symbol=sym, destination=hex(actual)))
    require(len(set((sym, dest) for _, _, sym, dest in spec.PLAN)) ==
            len(set(r[2] for r in spec.PLAN)) == len(set(r[3] for r in spec.PLAN)), "one-to-one bindings")
    result = base.compare(body, target, masks)
    require(result["relocation_qualified"], "non-relocation difference")
    return dict(name=spec.NAME, start=spec.START, end=spec.END, source_body_sha256=digest(body),
                target_body_sha256=digest(target), bindings=bindings, relocations=masks,
                comparison=result)


def run(spec):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rebuild", action="store_true")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    rebuild = args.rebuild or args.write
    node = base.Node()
    witnesses = check_node(node, spec)
    print(spec.HERE.name, "Linux x86-64 #115", base.TARGET)
    source = (spec.HERE / "enc.rs").read_text()
    binary, records = spec.HERE / "body.bin", spec.HERE / "records.json"
    if rebuild:
        print(subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip())
        print("rustc +1.95.0", *spec.FLAGS, "enc.rs")
        body, rels = build(source, spec.NAME, spec.FLAGS)
        require((body, rels) == build(source, spec.NAME, spec.FLAGS), "repeat build")
    else:
        body, rels = binary.read_bytes(), expected_rels(spec)
    target = node.read(spec.START, spec.END - spec.START)
    row = compare(spec, body, target, rels)
    report = dict(target_sha256=base.TARGET, source_sha256=digest(source.encode()),
                  flags=spec.FLAGS, fde_sha256=witnesses, record=row,
                  literals={hex(k): v.decode() for k, v in LITERALS.items()})
    print(json.dumps(row, sort_keys=True))
    for i in range(len(target)):
        bad = bytearray(target)
        bad[i] ^= 1
        require(base.rejected(lambda: compare(spec, body, bytes(bad), rels)), f"mutation {i}")
    for i, rel in enumerate(rels):
        bad = rels.copy()
        bad[i] = (*rel[:3], "wrong_symbol", rel[4])
        require(base.rejected(lambda: compare(spec, body, target, bad)), "symbol mutation")
        if rel[4]:
            bad[i] = (*rel[:4], rel[4][:-1] + b"!")
            require(base.rejected(lambda: compare(spec, body, target, bad)), "literal mutation")
    print("Rejected every target byte mutation, symbol substitution and literal corruption")
    if rebuild:
        changed, fields = build(source, spec.NAME, spec.CONTROL_FLAGS)
        require(base.rejected(lambda: compare(spec, changed, target, fields)), "compiler control")
        print("Rejected", spec.CONTROL_FLAGS, len(changed), digest(changed))
        for old, new in spec.VARIANTS:
            code, tests = source.split("#[cfg(test)]", 1)
            require(code.count(old) == 1, old)
            changed, fields = build(code.replace(old, new) + "#[cfg(test)]" + tests, spec.NAME, spec.FLAGS)
            require(base.rejected(lambda: compare(spec, changed, target, fields)), old)
            print("Rejected", old, "->", new, len(changed), digest(changed))
    if args.write:
        binary.write_bytes(body)
        records.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    require(binary.read_bytes() == body and json.loads(records.read_text()) == report, "saved evidence")


KEY_PREFIX = b"\x48\x8d\x35"
CONTROL_FLAGS = [f.replace("units=1", "units=16") for f in FLAGS]
if __name__ == "__main__":
    import sys
    run(sys.modules[__name__])
