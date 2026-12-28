# SPDX-License-Identifier: MIT
"""RE-012 #3927. Check the map quorum function without executing it."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import runpy
import struct
from tempfile import TemporaryDirectory

import capstone


MANIFEST_EXTERNAL = frozenset(set())


def manifest_entries(text, external=frozenset()):
    """Parse MANIFEST.sha256 lines into {name: digest}, refusing a
    duplicate name, a malformed line, or a name escaping the packet
    other than an explicitly pinned external entry."""
    entries = {}
    for line in text.splitlines():
        if not line.strip() or line.strip().startswith('#'):
            continue
        digest, sep, name = line.partition('  ')
        if not sep or len(digest) != 64 or not name:
            raise ValueError(f'malformed MANIFEST line: {line!r}')
        if (name.startswith('/') or '..' in name.split('/')) and name not in external:
            raise ValueError(f'MANIFEST name escapes the packet: {name!r}')
        if name in entries:
            raise ValueError(f'duplicate MANIFEST entry: {name!r}')
        entries[name] = digest
    return entries


def check_manifest():
    from hashlib import sha256
    here = Path(__file__).resolve().parent
    entries = manifest_entries((here / 'MANIFEST.sha256').read_text(),
                               MANIFEST_EXTERNAL)
    files = {p.relative_to(here).as_posix() for p in here.rglob('*')
             if p.is_file() and p.name != 'MANIFEST.sha256'
             and '__pycache__' not in p.parts}
    if set(entries) - MANIFEST_EXTERNAL != files:
        raise ValueError('manifest packet files')
    if set(entries) & MANIFEST_EXTERNAL != MANIFEST_EXTERNAL:
        raise ValueError('manifest external files')
    for name, digest in entries.items():
        if sha256((here / name).resolve().read_bytes()).hexdigest() != digest:
            raise ValueError(f'manifest hash {name}')

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
C = runpy.run_path(str(HERE/"compiler.py"))
W = runpy.run_path(str(HERE.parent/"RE-012-i3927-thread-closure-tables/witness.py"))
import unwind_compare_115 as U
from unwind_compare_115 import require

START, SIZE, SLOT = 0x56471b0, 1380, 0x64e7370
SHARD = ROOT / "research/byte-windows/node-runtime-map-quorum.json"
CALLERS = {0x2ad7140: 0x2ad8bca, 0x2cad9b0: 0x2cae3f6, 0x5a64aa0: 0x5a67f38, 0x5a6d390: 0x5a6d566}
DROPS = {0x5624e60: (0x5624ef6, 0x51dda90), 0x5644440: (0x56444d6, 0x51dda90),
         0x5242510: (0x5242586, 0x51dc470)}
GOT = {"first_list": (0x64e0ad0, 0x1506e40), "_rjem_sdallocx": (0x64df4a0, 0x635de30),
       "Once4call": (0x64df9f0, 0x5c87d50), "panic_in_cleanup": (0x64df4c0, 0x1680cab)}
DIRECT = {"vote": 0x38d2920, "values": 0x5acb4f0, "matched": 0x5346790,
          "dying_next17h9cd0239c6caad727": 0x51dc470, "dying_next17hf5112696114359ab": 0x51dda90,
          "BTreeSet": 0x5242510, "L1Map$LT$$u5b": 0x5624e60, "FirstKey": 0x5644440,
          "_Unwind_Resume": 0x63f0a50}
DATA = {".LCPI13_0": 0x451210, ".LCPI13_1": 0x450170, "6REPORT": 0x64f01c0,
        ".Lvtable.0": 0x63fe250, ".Lalloc_f2714e98e6c83a449f4d01b5f648a825": 0x63fe278}


def context(image):
    require(image.fdes[START]["end"] == START+SIZE and image.slots[SLOT] == hex(START), "gate extent")
    for start, pc in CALLERS.items():
        opcode, disp = struct.unpack("<2si", image.body(pc, 6))
        require(start <= pc and pc+6 <= image.fdes[start]["end"] and opcode == b"\xff\x15"
                and pc+6+disp == SLOT, "gate reference")
    for start, (pc, target) in DROPS.items():
        opcode, disp = struct.unpack("<Bi", image.body(pc, 5))
        require(start <= pc and pc+5 <= image.fdes[start]["end"] and opcode == 0xe8
                and pc+5+disp == target, "destructor")
    for slot, target in GOT.values():
        require(image.slots[slot] == hex(target) and target in image.fdes, "GOT")
    for name, target in DIRECT.items():
        require(name == "_Unwind_Resume" or target in image.fdes, "direct target")


def operands(body):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    fields, count, calls = [], 0, 0
    for op in md.disasm(body, START):
        count += 1
        calls += op.mnemonic == "call"
        if op.mnemonic == "call" and op.operands[0].type == capstone.CS_OP_IMM:
            require(op.imm_size == 4, "direct call")
            fields.append((op.address-START+op.imm_offset, 4, op.operands[0].imm))
        elif any(o.type == capstone.CS_OP_MEM and o.mem.base == capstone.x86.X86_REG_RIP
                 for o in op.operands):
            require(struct.unpack_from("<i", op.bytes, op.disp_offset)[0] == op.disp, "disp32")
            fields.append((op.address-START+op.disp_offset, 9 if op.mnemonic == "call" else 2,
                           op.address+op.size+op.disp))
    require(count == 294 and calls == 16 and op.address+op.size == START+SIZE and len(fields) == 23,
            "instruction coverage")
    return fields


def place(image, item):
    body = bytearray.fromhex(item["body"])
    require(item["name"] == "check_maps" and len(body) == SIZE
            and item["unwind"] == W["unwind"](image.frame(START)), "function or unwind")
    target = image.body(START, SIZE)
    different = [i for i in range(SIZE) if body[i] != target[i]]
    maps = {2: DATA, 4: DIRECT, 9: {k: v[0] for k, v in GOT.items()}}
    fields, end = [], 0
    for f, expected in zip(item["fields"], operands(target), strict=True):
        at, kind, symbol, add = [f[k] for k in ("offset", "kind", "symbol", "addend")]
        require(at == expected[0] and kind == expected[1] and end <= at <= SIZE-4
                and body[at:at+4] == bytes(4), "relocation field")
        dest, = [v for k, v in maps[kind].items() if k in symbol]
        require(add == (20 if at in (0x2de, 0x4c9) else -4) and dest+add+4 == expected[2], "binding")
        struct.pack_into("<i", body, at, dest+add-(START+at))
        fields.append(dict(f, address=dest))
        end = at+4
    require(body == target, "placed bytes")
    return bytes(body), dict(start=hex(START), length=SIZE, fields=fields, sha256=sha256(body).hexdigest(),
                             fixed_equal=SIZE-4*len(fields), raw_differences=different)


def extract(data):
    obj = U.Object(data)
    func, = [f for f in obj.functions() if f[0][0] == "check_maps"]
    return dict(W["function"](obj, func), unwind=W["unwind"](obj.frame(func[1], func[2])))


def windows(record):
    row, = record["records"]
    return dict(schema_version=1, windows=[
        dict(id="node115-runtime-map-quorum-56471b0", component="node-runtime", target="node115",
             start=START, end=START+SIZE, label="Gossip map quorum and ordered cleanup at 0x56471b0",
             source_kind="Rust 1.95.0, scheduled LLVM IR, one tied operand, placed RELA fields",
             boundary_basis="Full FDE, four calls through GOT, normalized unwind and two map destructors",
             target_body_sha256=row["sha256"], evidence=str((HERE/"records.json").relative_to(ROOT)),
             source=dict(path=str((HERE/"placed.bin").relative_to(ROOT)), encoding="binary",
                         offset=0, length=SIZE, body_sha256=row["sha256"]))])


def main():
    check_manifest()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    image = U.load_target()
    context(image)
    with TemporaryDirectory() as tmp:
        plain, item = map(extract, C["build"](Path(tmp)))
    code, row = place(image, item)
    sources = [HERE/"compiler.py", C["MODEL"], C["ENUM"], C["JEM"], C["MAP"]]
    result = dict(target_sha256=U.SHA256, plain=plain, compiler=item, records=[row],
                  sources={str(p.relative_to(ROOT)): sha256(p.read_bytes()).hexdigest() for p in sources},
                  callers={hex(k): hex(v) for k, v in CALLERS.items()})
    for path, value in ((HERE/"placed.bin", code), (HERE/"records.json", result), (SHARD, windows(result))):
        data = value if isinstance(value, bytes) else (json.dumps(value, indent=2)+"\n").encode()
        if args.write:
            path.write_bytes(data)
        require(path.read_bytes() == data, path.name)
    print("Linux x86-64 node #115", U.SHA256)
    print(hex(START), "prior size", len(plain["body"])//2, "raw equal", SIZE-len(row["raw_differences"]),
          "fixed equal", row["fixed_equal"], "placed equal", SIZE, "unwind equal")
    print("4 callers, 294 instructions, 23 relocation fields, 16 calls")


if __name__ == "__main__":
    main()
