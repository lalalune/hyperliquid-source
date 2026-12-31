"""Rebuild <BTreeSet<u64> as FromIterator<u64>>::from_iter for two 88-byte iterators and compare it with node 115."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
NODE = ROOT / "artifacts/node/115/hl-node"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
LENGTH = 504
TARGETS = ((0x5348750, 0x5B96410, "spot_meta"), (0x5348AF0, 0x5B8F0E0, "spot_meta"), (0x5347DE0, 0x5B89610, "btree_iter"))
BTREE_ITER_NEXT = 0x513F720
SPOT_META = 0x64768D8
SPOT_META_PATH = b"l1/src/spot_meta.rs"
FIELDS = {79: (4, b"\xe8", "collect"), 147: (4, b"\xe8", "bulk_build"), 191: (9, b"\xff\x15", "dealloc"),
          456: (9, b"\xff\x15", "driftsort"), 492: (9, b"\xff\x15", "dealloc"), 500: (4, b"\xe8", "unwind")}
NODE_DIRECT = {"bulk_build": 0x51D1500, "unwind": 0x63F0A50}
NODE_GOT = {"dealloc": (0x64DF4A0, 0x635DE30), "driftsort": (0x64E4E28, 0x36F9560)}
SOURCE_SYMBOL = {"collect": "spec_from_iter..SpecFromIter", "bulk_build": "bulk_build_from_sorted_iter",
                 "dealloc": "_rjem_sdallocx", "driftsort": "driftsort_main", "unwind": "_Unwind_Resume"}
ROOT_SYMBOL = "22btreeset_u64_from_iter5roots17h"
FROM_ITER = "BTreeSet$LT$T$GT$$u20$as$u20$core..iter..traits..collect..FromIterator"


def require(ok, message):
    if not ok:
        raise ValueError(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def output(*cmd):
    return subprocess.run(cmd, check=True, capture_output=True, text=True).stdout


class Elf:
    def __init__(self, path):
        self.path = Path(path)
        self.data = self.path.read_bytes()
        self.sections = {m[0]: tuple(int(x, 16) for x in m[1:]) for m in re.findall(
            r"\]\s+(\.\S+)\s+\S+\s+([0-9a-f]+)\s+([0-9a-f]+)\s+([0-9a-f]+)", output("readelf", "-WS", str(path)))}
        self.fdes = set(re.findall(r"FDE cie=\w+ pc=(\w+)\.\.(\w+)", output("readelf", "-Wwf", str(path))))
        self.rels = output("readelf", "-Wr", str(path))
        self.relative = {int(a, 16): int(b, 16) for a, b in re.findall(
            r"^(\w+)\s+\w+\s+R_X86_64_RELATIVE\s+(\w+)$", self.rels, re.M)}
        self.symbols = [(int(v, 16), int(size), name) for v, size, name in re.findall(
            r"^\s*\d+: (\w+)\s+(\d+) FUNC\s+\w+\s+\w+\s+\d+ (\S+)$", output("readelf", "-Ws", str(path)), re.M)]

    def read(self, addr, size):
        for name in (".text", ".data.rel.ro", ".rodata", ".got"):
            base, off, length = self.sections[name]
            if base <= addr and addr + size <= base + length:
                return self.data[addr - base + off:addr - base + off + size]
        raise ValueError("address outside known sections")

    def body(self, start, length):
        require((f"{start:016x}", f"{start + length:016x}") in self.fdes, "FDE extent")
        return self.read(start, length)

    def location(self, addr):
        record = self.read(addr, 24)
        length, line, col = struct.unpack("<QII", record[8:])
        return self.read(self.relative[addr], length), line, col

    def section_of(self, addr):
        for name, (base, _, length) in self.sections.items():
            if base and base <= addr < base + length:
                return name
        return None

    def starts(self):
        return {int(a, 16) for a, _ in self.fdes}


def destinations(body, base):
    dest = {}
    for off, (_, op, _) in FIELDS.items():
        require(body[off - len(op):off] == op, "instruction kind")
        dest[off] = base + off + 4 + struct.unpack_from("<i", body, off)[0]
    return dest


def roles(elf, dest, collect, evidence):
    for off, (_, _, role) in FIELDS.items():
        if role == "collect":
            require(dest[off] == collect and collect in elf.starts(), "collect callee")
            [end] = [int(b, 16) for a, b in elf.fdes if int(a, 16) == collect]
            code = elf.read(collect, end - collect)
            if evidence == "spot_meta":
                leas = [collect + i + 7 + struct.unpack_from("<i", code, i + 3)[0] for i in range(len(code) - 7)
                        if code[i] in (0x48, 0x4C) and code[i + 1] == 0x8D and code[i + 2] & 0xC7 == 5]
                require(SPOT_META in leas, "collect callee references the spot_meta.rs Location")
                require(elf.location(SPOT_META) == (SPOT_META_PATH, 119, 33), "spot_meta.rs:119:33")
            else:
                calls = [collect + i + 5 + struct.unpack_from("<i", code, i + 1)[0] for i in range(len(code) - 5) if code[i] == 0xE8]
                require(calls.count(BTREE_ITER_NEXT) == 2, "collect callee walks a btree_map::Iter")
        elif role in NODE_DIRECT:
            require(dest[off] == NODE_DIRECT[role], role)
            require((role == "unwind") == (elf.section_of(dest[off]) == ".plt"), role + " section")
        else:
            slot, func = NODE_GOT[role]
            require(dest[off] == slot and elf.relative.get(slot) == func, role + " GOT slot")
            require(elf.section_of(slot) == ".got", role + " GOT section")


def compare(row, src, dst):
    require(len(src) == len(dst) == LENGTH, "body length")
    require([r["offset"] for r in row["relocations"]] == list(FIELDS), "field census")
    for r in row["relocations"]:
        require((r["width"], r["kind"], r["addend"]) == (4, FIELDS[r["offset"]][0], -4), "relocation metadata")
    require(destinations(src, row["source_va"]) == {int(k): v for k, v in row["source_dest"].items()}, "source destination")
    require(destinations(dst, row["start"]) == {int(k): v for k, v in row["target_dest"].items()}, "target destination")
    mask = {off + i for off in FIELDS for i in range(4)}
    diff = [i for i, (a, b) in enumerate(zip(src, dst)) if a != b]
    require(set(diff) <= mask, "unmasked mismatch")
    return dict(raw_difference_offsets=diff, non_relocation_bytes=LENGTH - len(mask),
                equal_non_relocation_bytes=LENGTH - len(mask), raw_equal_bytes=LENGTH - len(diff))


def controls(row, src, dst):
    for side in range(2):
        pair = [bytearray(src), bytearray(dst)]
        for i in range(LENGTH):
            pair[side][i] ^= 1
            try:
                compare(row, bytes(pair[0]), bytes(pair[1]))
            except ValueError:
                pair[side][i] ^= 1
                continue
            raise ValueError(f"mutation survived at {i}")
    return 2 * LENGTH


def text_relocations(elf, va):
    found = []
    for line in re.split(r"Relocation section \S*\.rela\.text\S*", elf.rels, maxsplit=1)[1].split("\n\n")[0].splitlines():
        if not re.match(r"^[0-9a-f]{16}\s", line):
            continue
        addr, info, kind_name, _, name, sign, add = line.split()[:7]
        off = int(addr, 16) - va
        if 0 <= off < LENGTH:
            found.append((off, int(info, 16) & 0xFFFFFFFF, kind_name, name, sign + add))
    return found


def build():
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        env = dict(os.environ, CARGO_HOME=tmp + "/home", CARGO_TARGET_DIR=tmp + "/target")
        env.pop("CARGO_PROFILE_RELEASE_CODEGEN_UNITS", None)
        subprocess.run(["cargo", "+1.95.0", "rustc", "--bin", "set-probe", "--release", "--offline", "--locked",
                        "--", "-C", "link-arg=-Wl,--emit-relocs"], cwd=HERE / "crate", env=env, check=True)
        elf = Elf(Path(tmp) / "target/release/set-probe")
        [(root, rsize, _)] = [s for s in elf.symbols if ROOT_SYMBOL in s[2]]
        code = elf.read(root, rsize)
        targets = [root + i + 7 + struct.unpack_from("<i", code, i + 3)[0]
                   for i in range(rsize - 7) if code[i] in (0x48, 0x4C) and code[i + 1] == 0x8D and code[i + 2] & 0xC7 == 5]
        bodies = []
        for va in targets:
            [(_, size, symbol)] = [s for s in elf.symbols if s[0] == va and FROM_ITER in s[2]]
            require(size == LENGTH, "symbol size")
            body = elf.body(va, LENGTH)
            dest = destinations(body, va)
            relocs = []
            for off, kind, kind_name, name, addend in text_relocations(elf, va):
                require(off in FIELDS, "relocation outside a field")
                role = FIELDS[off][2]
                require(kind == FIELDS[off][0] and addend == "-4", "relocation kind or addend")
                require(SOURCE_SYMBOL[role] in name, "source symbol for " + role)
                relocs.append(dict(offset=off, width=4, kind=kind, type=kind_name, addend=-4, symbol=name, role=role))
            require([r["offset"] for r in relocs] == list(FIELDS), "relocation census")
            bodies.append((dict(source_va=va, source_symbol=symbol, source_dest={str(k): v for k, v in dest.items()},
                                source_body_sha256=digest(body), relocations=relocs), body))
        require(len(bodies) == len(TARGETS), "one from_iter root per target")
        return bodies


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    version = output("rustc", "+1.95.0", "-V").strip()
    require(version == "rustc 1.95.0 (59807616e 2026-04-14)", "compiler")
    require("registry+" not in (HERE / "crate/Cargo.lock").read_text(), "registry dependency")
    node = Elf(NODE)
    require(digest(node.data) == SHA, "wrong capture")
    print(HERE.name, SHA, version)
    (ROOT / "work").mkdir(exist_ok=True)
    first = build()
    require(first == build(), "independent builds differ")
    print("two fresh offline builds agree")
    rows, blob = [], b""
    for (start, collect, evidence), (common, src) in zip(TARGETS, first):
        dst = node.body(start, LENGTH)
        dest = destinations(dst, start)
        roles(node, dest, collect, evidence)
        row = dict(start=start, end=start + LENGTH, source_offset=len(blob), **common,
                   target_dest={str(k): v for k, v in dest.items()}, target_hex=dst.hex(), target_body_sha256=digest(dst))
        row["comparison"] = compare(row, src, dst)
        row["mutations_rejected"] = controls(row, src, dst)
        print(hex(start), "source", hex(common["source_va"]), row["comparison"], "rejected", row["mutations_rejected"])
        print("  target fields", {k: hex(v) for k, v in dest.items()})
        rows.append(row)
        blob += src
    for r in first[0][0]["relocations"]:
        print("field", r["offset"], r["type"], r["role"], r["symbol"][:70])
    packet = dict(target_sha256=SHA, compiler=version, records=rows)
    for name, data in [("records.json", (json.dumps(packet, indent=2, sort_keys=True) + "\n").encode()), ("bodies.bin", blob)]:
        path = HERE / name
        if args.write:
            path.write_bytes(data)
        require(data == path.read_bytes(), name)
    print("records.json and bodies.bin reproduce")


if __name__ == "__main__":
    main()
