"""Static #115 batch admission. Only standalone Rust test fixtures are executed."""
import argparse
import importlib.util
import json
from pathlib import Path
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
spec = importlib.util.spec_from_file_location(
    "staking_batch1", HERE.parent / "RE-008-node115-staking-identity-batch-1/verify.py")
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)
require, digest = base.require, base.digest
FLAGS = ["--edition=2024", "--crate-type=staticlib", "-Copt-level=2",
         "-Coverflow-checks=yes", "-Ccodegen-units=16",
         "--emit=obj"]
# RELA offset, type, symbol, GOT slot and instruction prefix
PLAN = [
    (0x49, 9, "memcmp", 0x64DFB50, b"\x4c\x8b\x3d"),
    (0x101, 9, "is_signer", 0x64E7738, b"\xff\x15"),
    (0x184, 9, "memcmp", 0x64DFB50, b"\x4c\x8b\x25"),
]
NAME = "batch_gate"
START, END = 0x3C3CFC0, 0x3C3D235


def build(source):
    with tempfile.TemporaryDirectory() as td:
        folder = Path(td)
        (folder / "gate.rs").write_text(source)
        subprocess.run(["rustc", "+1.95.0", *FLAGS, "gate.rs"], cwd=folder, check=True)
        hits = [fn for obj in folder.glob("*.o")
                if (fn := base.Object(obj.read_bytes()).function(NAME))]
        require(len(hits) == 1, "unique function definition")
        return hits[0]


def check_node(node):
    require(node.fdes({START, 0x3C3B2B0}) == {START: END - START, 0x3C3B2B0: 1235},
            "entry and signer membership FDEs")
    require(node.relative(0x64E6430) == START, "entry GOT")
    require(node.relative(0x64E7738) == 0x3C3B2B0, "signer membership GOT")
    tables = {s["name"]: node.read(s["address"], s["size"]) for s in node.sections
              if s["name"] in (".rela.dyn", ".dynsym", ".dynstr")}
    slots = [(info, add) for addr, info, add in struct.iter_unpack("<QQq", tables[".rela.dyn"])
             if addr == 0x64DFB50]
    [(info, add)] = slots
    name, = struct.unpack_from("<I", tables[".dynsym"], (info >> 32) * 24)
    require((info & 0xffffffff, add) == (6, 0) and
            tables[".dynstr"][name:].startswith(b"memcmp\0"), "memcmp GLOB_DAT")


def compare(body, target, rels):
    require(len(body) == len(target) == END - START, "extent")
    require(rels == [(at, kind, -4, sym) for at, kind, sym, _, _ in PLAN], "object bindings")
    masks, bindings = [], []
    for at, kind, sym, dest, prefix in PLAN:
        require(body[at:at+4] == bytes(4), "unplaced object field")
        require(target[at-len(prefix):at] == prefix, "instruction")
        actual = START + at + 4 + struct.unpack_from("<i", target, at)[0]
        require(actual == dest, "destination")
        masks.append(dict(offset=at, kind=kind, width=4, addend=-4))
        bindings.append(dict(offset=at, symbol=sym, destination=hex(actual)))
    require(len({(b["symbol"], b["destination"]) for b in bindings}) ==
            len({b["symbol"] for b in bindings}) ==
            len({b["destination"] for b in bindings}), "one-to-one bindings")
    result = base.compare(body, target, masks)
    require(result["relocation_qualified"], "non-relocation difference")
    return dict(name=NAME, start=START, end=END, source_body_sha256=digest(body),
                target_body_sha256=digest(target), bindings=bindings, relocations=masks,
                comparison=result)


def verify(rebuild, write=False):
    node = base.Node()
    check_node(node)
    print(HERE.name, "Linux x86-64 #115", base.TARGET)
    source = (HERE / "gate.rs").read_text()
    binary, records = HERE / "body.bin", HERE / "records.json"
    if rebuild:
        print(subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip())
        print("rustc +1.95.0", *FLAGS, "gate.rs")
        body, rels = build(source)
        require((body, rels) == build(source), "repeat build")
    else:
        body = binary.read_bytes()
        rels = [(at, kind, -4, sym) for at, kind, sym, _, _ in PLAN]
    target = node.read(START, END - START)
    row = compare(body, target, rels)
    report = dict(target_sha256=base.TARGET, source_sha256=digest(source.encode()),
                  flags=FLAGS, record=row)
    print(json.dumps(row, sort_keys=True))
    for i in range(len(target)):
        bad = bytearray(target)
        bad[i] ^= 1
        require(base.rejected(lambda: compare(body, bytes(bad), rels)), f"mutation {i}")
    for i in range(len(rels)):
        bad = rels.copy()
        bad[i] = (*rels[i][:3], "is_signer" if rels[i][3] == "memcmp" else "memcmp")
        require(base.rejected(lambda: compare(body, target, bad)), "symbol mutation")
    print("Rejected all byte mutations including destinations, and all symbol substitutions")
    if rebuild:
        for old, new in [("CSigner(2)", "CSigner(1)"), ("!*mode", "*mode"),
                         ("h.height == height", "h.height != height"),
                         ("s.bypass.contains", "s.restricted.contains")]:
            # Apply controls only to the non-test code.
            code, tests = source.split("#[cfg(test)]", 1)
            require(code.count(old) == 1, old)
            changed, fields = build(code.replace(old, new) + "#[cfg(test)]" + tests)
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
