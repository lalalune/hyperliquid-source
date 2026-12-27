#!/usr/bin/env python3
"""RE-007, node #115. Compare one complete Rust function without executing hl-node."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare, require
from elf_index import sections

NODE = ROOT / "artifacts/node/115/hl-node"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
RUST = "rustc 1.95.0 (59807616e 2026-04-14)"
FUNC = "force_cross_leverage"
START, END = 0x42019B0, 0x4201DC4
BODY_SHA = "1ec107d9af9b29b937893a565a19eef17e4883ee516e1860a1ab31cc4df6a74f"
CALL = 0x447E41A
INDEX, FDE, CIE = 75606, 0xE88DD4, 0xCA6ED8
CIE_BYTES = bytes.fromhex("1400000000000000017a5200017810011b0c070890010000")
FDE_BYTES = bytes.fromhex(
    "4c000000001f1e00d48b37031404000000410e10420e18420e20420e28420e30410e38470e"
    "e00283078c068d058e048f038602031c030e38410e30420e28420e20420e18420e10410e08"
    "410ee0020000"
)
# Operand offset, ELF relocation type, addend, symbol role and linked destination.
BINDINGS = [
    (47, 4, -4, "5entry17h", 0x3CD25C0),
    (119, 4, -4, "default_leverage", 0x420ADB0),
    (293, 4, -4, "insert_entry", 0x3708E80),
    (539, 4, -4, "insert_mut", 0x4546900),
    (679, 2, 20, "BUILD_MODE_TEXT", 0x64F01D8),
    (742, 4, -4, "resize", 0x4206F70),
    (802, 4, -4, "update_leverage", 0x44831A0),
    (845, 2, -4, "bounds message", 0x7C624D),
    (852, 2, -4, "entry location", 0x647DC88),
    (863, 9, -4, "expect_failed", 0x64DF770),
    (880, 2, -4, "metadata location", 0x64768A8),
    (886, 9, -4, "unwrap_failed", 0x64DF830),
    (913, 2, -4, "quantity location", 0x6483E68),
    (937, 9, -4, "quantity_alert", 0x64E4EA8),
    (956, 2, 20, "BUILD_MODE_TEXT", 0x64F01D8),
    (971, 2, -4, "BUILD_MODE_TEXT", 0x64F01C0),
    (996, 2, 20, "BUILD_MODE_TEXT", 0x64F01D8),
    (1003, 2, -4, "once vtable", 0x63FE250),
    (1010, 2, -4, "once location", 0x63FE278),
    (1032, 9, -4, "Once4call", 0x64DF9F0),
]
GOT = {
    0x64DF770: 0x1680BD0,
    0x64DF830: 0x1680C10,
    0x64E4EA8: 0x4524E40,
    0x64DF9F0: 0x5C87D50,
}
LOCATIONS = {
    0x647DC88: (b"base/src/l1_map/entry.rs", 64, 17),
    0x64768A8: (b"l1/src/perp_meta.rs", 163, 38),
    0x6483E68: (b"l1/src/qtys/mod.rs", 834, 1),
    0x63FE278: (b"/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/std/src/sync/once.rs", 219, 20),
}
LAZY_BASE, LAZY_ONCE, LAZY_INIT, ONCE_VTABLE = 0x64F01C0, 0x64F01D8, 0x1568DE0, 0x63FE250
MESSAGE = b"Out of bounds access"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def u32(data, offset):
    return struct.unpack_from("<I", data, offset)[0]


def rel32(data, offset, base):
    return base + offset + 4 + struct.unpack_from("<i", data, offset)[0]


def frame(data, pos, cie, linked):
    """Compare the full CFA program, including padding. zR excludes an LSDA."""
    require(data[cie:cie + len(CIE_BYTES)] == CIE_BYTES, "zR CIE")
    require(pos + 4 - u32(data, pos + 4) == cie, "CIE pointer")
    record = data[pos:pos + 4 + u32(data, pos)]
    require(record[12:] == FDE_BYTES[12:] and u32(record, 12) == END - START,
            "FDE range, augmentation or CFA")
    require(record[16] == 0, "unexpected augmentation")
    if linked:
        require(record == FDE_BYTES and pos + 8 + struct.unpack_from("<i", record, 8)[0] == START, "FDE PC")
    else:
        require(u32(record, 8) == 0, "unrelocated PC")
    return record[17:].hex()


def live(path):
    data = path.read_bytes()
    require(sha(data) == SHA, "node #115 SHA-256")
    table = {s["name"]: s for s in sections(data)}

    def read(name, va, length):
        sec = table[name]
        delta = va - sec["address"]
        require(0 <= delta <= sec["size"] - length, name)
        pos = sec["offset"] + delta
        return data[pos:pos + length]

    hdr = table[".eh_frame_hdr"]["address"]
    row = read(".eh_frame_hdr", hdr + 12 + 8 * INDEX, 8)
    require(tuple(hdr + n for n in struct.unpack("<ii", row)) == (START, FDE), "FDE index")
    eh = table[".eh_frame"]
    require(eh["address"] == eh["offset"], "eh_frame mapping")
    frame(data, FDE, CIE, True)
    caller = read(".text", CALL, 5)
    require(caller[0] == 0xE8 and rel32(caller, 1, CALL) == START, "caller")
    sec = table[".rela.dyn"]
    dyn = {a: v for a, k, v in struct.iter_unpack(
        "<QQq", read(".rela.dyn", sec["address"], sec["size"])) if k == 8}
    for slot, dest in GOT.items():
        require(dyn.get(slot) == dest, "GOT target")
    for va, (name, line, col) in LOCATIONS.items():
        require(read(".rodata", dyn[va], len(name)) == name, "location path")
        require(read(".data.rel.ro", va + 8, 16) == struct.pack("<QII", len(name), line, col),
                "location coordinates")
    require(dyn.get(LAZY_BASE) == LAZY_INIT, "LazyLock init fn")
    require(read(".data.rel.ro", ONCE_VTABLE, 24) == struct.pack("<QQQ", 0, 8, 8), "once vtable header")
    require(dyn.get(ONCE_VTABLE + 24) == 0x1568980 and dyn.get(ONCE_VTABLE + 32) == 0x155FD80,
            "once vtable methods")
    require(read(".rodata", 0x7C624D, len(MESSAGE)) == MESSAGE, "bounds message")
    target = read(".text", START, END - START)
    require(sha(target) == BODY_SHA, "target body")
    for offset, _, _, role, dest in BINDINGS:
        require(rel32(target, offset, START) == dest, role)
    return target


class Object:
    """Read ELF64 RELA, including section symbols and cross-CGU constants."""
    def __init__(self, path):
        buf = path.read_bytes()
        require(struct.unpack_from("<HH", buf, 16) == (1, 62), "expected x86-64 ET_REL")
        secs = sections(buf)
        self.names = [s["name"] for s in secs]
        self.parts = [buf[s["offset"]:s["offset"] + s["size"]] for s in secs]
        base = struct.unpack_from("<Q", buf, 40)[0]
        stride = struct.unpack_from("<H", buf, 58)[0]
        symtab = self.names.index(".symtab")
        strings = self.parts[u32(buf, base + stride * symtab + 40)]
        self.symbols = []
        for n, info, _, idx, value, size in struct.iter_unpack("<IBBHQQ", self.parts[symtab]):
            name = strings[n:strings.index(b"\0", n)].decode()
            self.symbols.append((name or self.names[idx], idx, value, size, info & 15))

    def relocs(self, index):
        i = self.names.index(".rela" + self.names[index])
        for off, info, addend in struct.iter_unpack("<QQq", self.parts[i]):
            yield off, info & 0xFFFFFFFF, addend, self.symbols[info >> 32]


def extract(objects):
    (obj, symbol), = [(o, s) for o in objects for s in o.symbols
                      if s[4] == 2 and FUNC + "17h" in s[0]]
    _, index, start, size, _ = symbol
    body = obj.parts[index]
    require(start == 0 and size == len(body) == END - START, f"STT_FUNC extent {size}")
    fields = []
    for (off, kind, addend, sym), (want, typ, want_add, role, dst) in zip(
            obj.relocs(index), BINDINGS, strict=True):
        require((off, kind, addend) == (want, typ, want_add), role)
        name, section, value, _, _ = sym
        if kind != 2:
            require(role in name, f"wrong callee {name}")
        elif dst in (LAZY_BASE, LAZY_ONCE):
            require(role in name, f"wrong static {name}")
            require(len(obj.parts[section]) >= 32, "LazyLock static size")
        else:
            owner = obj
            if not section:
                (owner, section, value), = [(o, s[1], s[2]) for o in objects
                                            for s in o.symbols if s[0] == name and s[1]]
            payload = owner.parts[section][value:]
            if dst in LOCATIONS:
                require(len(payload) == 24, "Location size")
                (pos, k, add, file_sym), = owner.relocs(section)
                length, line, col = struct.unpack_from("<QII", payload, 8)
                path = owner.parts[file_sym[1]][file_sym[2] + add:][:length]
                if dst == 0x63FE278:
                    require((pos, k, path, line, col) == (0, 1, LOCATIONS[dst][0], 219, 20),
                            "once Location source")
                else:
                    file = b"src/map.rs" if dst == 0x647DC88 else b"src/lib.rs"
                    require((pos, k, path) == (0, 1, file) and line and col, "Location source")
            elif dst == ONCE_VTABLE:
                require(len(payload) == 40 and payload[:24] == struct.pack("<QQQ", 0, 8, 8),
                        "once vtable payload")
                vrels = list(owner.relocs(section))
                require([r[0] for r in vrels] == [24, 32], "once vtable relocs")
            else:
                require(payload == MESSAGE, "message source")
        fields.append(dict(offset=off, width=4, kind=kind, addend=addend, role=role, target=dst))
    eh = obj.names.index(".eh_frame")
    (off, typ, addend), = [(o, t, a) for o, t, a, sym in obj.relocs(eh) if sym[1] == index]
    require((typ, addend) == (2, 0), "FDE relocation")
    pos = off - 8
    data = obj.parts[eh]
    cfa = frame(data, pos, pos + 4 - u32(data, pos + 4), False)
    return body, dict(cfa=cfa, lsda=None, relocations=fields)


def build():
    version = subprocess.check_output(["rustc", "-V"], text=True).strip()
    require(version == RUST, version)
    with tempfile.TemporaryDirectory() as tmp:
        subprocess.run(["rustc", "--crate-name", "risk", "--edition=2024", "-O",
                        "--crate-type=lib", "-Coverflow-checks=yes", "--emit=obj",
                        "-Ccodegen-units=16", "--out-dir", tmp, "src/lib.rs"],
                       cwd=HERE / "harness", check=True)
        return extract([Object(p) for p in Path(tmp).glob("*.o")])


def place(body, obj):
    require(len(body) == END - START, "extent")
    require(obj["lsda"] is None and obj["cfa"] == FDE_BYTES[17:].hex(), "unwind")
    placed = bytearray(body)
    for field, (off, typ, want_add, role, dst) in zip(obj["relocations"], BINDINGS, strict=True):
        require(field == dict(offset=off, width=4, kind=typ, addend=want_add, role=role, target=dst),
                "relocation descriptor")
        require(body[off:off + 4] == bytes(4), "nonzero object operand")
        struct.pack_into("<i", placed, off, dst - START - off - 4)
    require(sha(placed) == BODY_SHA, "placed SHA-256")
    return bytes(placed)


def controls(body, obj):
    masked = {j for i, *_ in BINDINGS for j in range(i, i + 4)}
    count = 0

    def reject(code, record):
        try:
            place(code, record)
        except ValueError:
            return
        raise ValueError("accepted corruption")

    for i in range(len(body)):
        bad = bytearray(body)
        bad[i] ^= 1
        reject(bad, obj)
        count += int(i not in masked)
    reject(body[1:] + b"\0", obj)
    reject(body[:-1], obj)
    reject(body, dict(obj, cfa=""))
    reject(body, dict(obj, lsda=1))
    fields = obj["relocations"]
    reject(body, dict(obj, relocations=fields[:-1]))
    for key in ("target", "offset", "kind", "addend"):
        bad = [dict(fields[0], **{key: fields[0][key] + 1}), *fields[1:]]
        reject(body, dict(obj, relocations=bad))
    return dict(literal_flips=count, operand_flips=len(masked), structural=9)


def node_path():
    if os.environ.get("HL_NODE_115_BIN"):
        return Path(os.environ["HL_NODE_115_BIN"])
    if NODE.is_file() and NODE.stat().st_size > 1024:
        return NODE
    return None


def verify(rebuild=False, run_controls=False):
    doc = json.loads((HERE / "evidence.json").read_text())
    body = (HERE / "body.bin").read_bytes()
    obj = doc["object"]
    require(sha(body) == doc["object_sha256"], "object digest")
    if rebuild:
        require(build() == (body, obj), "compiler output drift")
    target = place(body, obj)
    path = node_path()
    if path:
        require(live(path) == target, "linked bytes")
    elif rebuild:
        raise ValueError("live rebuild requires node #115 or HL_NODE_115_BIN")
    result = compare(body, target, obj["relocations"])
    require(result == doc["comparison"] and result["relocation_qualified"], "comparison")
    require(doc["target"] == identity(), "identity")
    print(f"{FUNC} {START:#x}..{END:#x} {len(body)} B | "
          f"{'rebuilt' if rebuild else 'committed'} | {'live #115' if path else 'digest replay'}")
    print(f"raw {result['raw_equal_bytes']}/{len(body)}, "
          f"non-relocation {result['equal_non_relocation_bytes']}/{result['non_relocation_bytes']} "
          f"(100.00%), diffs [], {len(BINDINGS)} bindings, placed SHA-256 {BODY_SHA}")
    print(f"FDE {FDE:#x}, CIE {CIE:#x}, exact CFA, NO-LSDA, object SHA-256 {sha(body)}")
    if run_controls:
        print("rejected", controls(body, obj))
    return result


def identity():
    return dict(node115_sha256=SHA, start=START, end=END, file_offset=START - 4096,
                fde=FDE, index=INDEX, cie=CIE, lsda=None, caller=CALL, body_sha256=BODY_SHA)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    mode = cli.add_mutually_exclusive_group()
    mode.add_argument("--rebuild", action="store_true")
    mode.add_argument("--check", action="store_true", help="check the committed object (default)")
    cli.add_argument("--controls", action="store_true")
    args = cli.parse_args()
    verify(args.rebuild, args.controls)
