"""Static #115 signer queries. Only standalone Rust test fixtures are executed."""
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
FLAGS = ["--edition=2024", "--crate-type=staticlib", "-Copt-level=3",
         "-Coverflow-checks=yes", "-Ccodegen-units=16",
         "--emit=obj"]
SEARCH = ("_ZN5alloc11collections9vec_deque21VecDeque$LT$T$C$A$GT$"
          "16binary_search_by17h1d335b00440ac7e0E")
DROP = (".text._ZN55_$LT$lookup..Error$u20$as$u20$core..ops..drop..Drop$GT$"
        "4drop17hd5bf9deab7d35848E")
PLAN = [
    (0x50, 9, "memcmp", 0x64DFB50, b"\x4c\x8b\x2d"),
    (0x106, 4, SEARCH, 0x4554CB0, b"\xe8"),
    (0x14A, 4, DROP, 0x3D08DF0, b"\xe8"),
]
NAME = "signer_of"
START, END = 0x3C3F5A0, 0x3C3F77D


def build(source, flags=FLAGS):
    hits = []
    with tempfile.TemporaryDirectory() as td:
        folder = Path(td)
        (folder / "lookup.rs").write_text(source)
        subprocess.run(["rustc", "+1.95.0", *flags, "lookup.rs"], cwd=folder, check=True)
        for obj in folder.glob("*.o"):
            with obj.open("rb") as stream:
                elf = ELFFile(stream)
                section = elf.get_section_by_name(".text." + NAME)
                if section is None:
                    continue
                symbols = elf.get_section_by_name(".symtab")
                fn, = symbols.get_symbol_by_name(NAME)
                require(fn["st_info"].type == "STT_FUNC" and fn["st_value"] == 0
                        and fn["st_size"] == section.data_size
                        and elf.get_section(fn["st_shndx"]).name == section.name, "whole function")
                fields = []
                for rela in elf.iter_sections():
                    if rela["sh_type"] != "SHT_RELA" or rela["sh_info"] != fn["st_shndx"]:
                        continue
                    for r in rela.iter_relocations():
                        sym = symbols.get_symbol(r["r_info_sym"])
                        name = sym.name
                        if sym["st_info"].type == "STT_SECTION":
                            require(sym["st_value"] == 0, "section base")
                            name = elf.get_section(sym["st_shndx"]).name
                        fields.append((r["r_offset"], r["r_info_type"], r["r_addend"], name))
                hits.append((section.data(), sorted(fields)))
    require(len(hits) == 1, "unique function definition")
    return hits[0]


def check_node(node):
    expected = {START: END - START, 0x3D3B020: 526, 0x4554CB0: 455, 0x3D08DF0: 842}
    require(node.fdes(expected) == expected, "caller, lookup and callee FDEs")
    call = node.read(0x3D3B0B7, 6)
    require(call[:2] == b"\xff\x15" and
            0x3D3B0BD + struct.unpack_from("<i", call, 2)[0] == 0x64E4F48 and
            node.relative(0x64E4F48) == START, "protected owner lookup")
    require(node.read(0x3D3B0BD, 7) == bytes.fromhex("66817c2470a201"), "caller tag")
    # The only cleanup reached here carries NoProfile. Trace its dispatch
    # table arm separately from the caller's three relocations.
    require(node.read(0x3D08DF5, 24) == bytes.fromhex(
        "0fb707 3def000000 7f2c 83c0c3 3d9b000000 0f879d010000"), "cleanup index")
    lea = node.read(0x3D08E0D, 7)
    table = 0x3D08E14 + struct.unpack_from("<i", lea, 3)[0]
    require(lea[:3] == bytes.fromhex("488d0d") and table == 0x7B89D8
            and node.read(0x3D08E14, 9) == bytes.fromhex("48630481 4801c8 ffe0"), "dispatch")
    arm = table + struct.unpack("<i", node.read(table + 4 * (0x95 - 0x3D), 4))[0]
    require(arm == 0x3D08FAA and node.read(arm, 6) == bytes.fromhex("5b415e415fc3"),
            "NoProfile cleanup returns")
    tables = {s["name"]: node.read(s["address"], s["size"]) for s in node.sections
              if s["name"] in (".rela.dyn", ".dynsym", ".dynstr")}
    slots = [(info, add) for addr, info, add in struct.iter_unpack("<QQq", tables[".rela.dyn"])
             if addr == 0x64DFB50]
    [(info, add)] = slots
    name, = struct.unpack_from("<I", tables[".dynsym"], (info >> 32) * 24)
    require((info & 0xffffffff, add) == (6, 0) and
            tables[".dynstr"][name:].startswith(b"memcmp\0"), "memcmp GLOB_DAT")
    return {hex(k): digest(node.read(k, v)) for k, v in expected.items()}


def compare(body, target, rels):
    require(len(body) == len(target) == END - START, "extent")
    require(rels == [(at, kind, -4, sym) for at, kind, sym, _, _ in PLAN], "object bindings")
    require(len({x[2] for x in PLAN}) == len({x[3] for x in PLAN}) == len(PLAN),
            "distinct symbol/destination pairs")
    masks, bindings = [], []
    for at, kind, sym, dest, prefix in PLAN:
        require(body[at:at+4] == bytes(4), "unplaced object field")
        require(target[at-len(prefix):at] == prefix, "instruction")
        actual = START + at + 4 + struct.unpack_from("<i", target, at)[0]
        require(actual == dest, "destination")
        masks.append(dict(offset=at, kind=kind, width=4, addend=-4))
        bindings.append(dict(offset=at, symbol=sym, destination=hex(actual)))
    result = base.compare(body, target, masks)
    require(result["relocation_qualified"], "non-relocation difference")
    return dict(name=NAME, start=START, end=END, source_body_sha256=digest(body),
                target_body_sha256=digest(target), bindings=bindings, relocations=masks,
                comparison=result)


def verify(rebuild, write=False):
    node = base.Node()
    witnesses = check_node(node)
    print(HERE.name, "Linux x86-64 #115", base.TARGET)
    source = (HERE / "lookup.rs").read_text()
    binary, records = HERE / "body.bin", HERE / "records.json"
    if rebuild:
        print(subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip())
        print("rustc +1.95.0", *FLAGS, "lookup.rs")
        body, rels = build(source)
        require((body, rels) == build(source), "repeat build")
    else:
        body = binary.read_bytes()
        rels = [(at, kind, -4, sym) for at, kind, sym, _, _ in PLAN]
    target = node.read(START, END - START)
    row = compare(body, target, rels)
    report = dict(target_sha256=base.TARGET, source_sha256=digest(source.encode()),
                  flags=FLAGS, fde_sha256=witnesses, record=row)
    print(json.dumps(row, sort_keys=True))
    for i in range(len(target)):
        bad = bytearray(target)
        bad[i] ^= 1
        require(base.rejected(lambda: compare(body, bytes(bad), rels)), f"mutation {i}")
    for i in range(len(rels)):
        bad = rels.copy()
        bad[i] = (*rels[i][:3], rels[i-1][3])
        require(base.rejected(lambda: compare(body, target, bad)), "symbol mutation")
    print("Rejected all byte mutations including destinations, and all symbol substitutions")
    if rebuild:
        changed, fields = build(source, [f.replace("units=16", "units=1") for f in FLAGS])
        require(base.rejected(lambda: compare(changed, target, fields)), "single unit")
        print("Rejected single codegen unit", len(changed), digest(changed))
        for old, new in [("u8; 60", "u8; 59"), ("NoProfile = 0x95", "NoProfile = 0x96"),
                         ("Last = 0x1a1", "Last = 0x1a0"), ("u8; 208", "u8; 216"),
                         ("state.find(key)?", "state.profiles.get(key).ok_or(Error::NoProfile)?")]:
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
