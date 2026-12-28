# SPDX-License-Identifier: MIT
"""RE-012 #3927. Compare one Rust freeze writer to Linux x86-64 node #115 offline."""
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
PREV = HERE.parent / "RE-012-i3927-freeze-writer-unwind"
V = runpy.run_path(str(PREV / "verify.py"))
B = runpy.run_path(str(HERE / "compiler.py"))
L, C, U, require, START = (V[k] for k in ("L", "C", "uc", "require", "VA"))
W = C["W"]
SIZE = 2248
PLAIN = json.loads((PREV / "writer.json").read_bytes())
SHARD = ROOT / "research/byte-windows/node-runtime-profiled-locks-wave34.json"

# Bindings by compiler symbol. Destinations are observations from #115.
DIRECT = {
    "Timespec3now": 0x5c842e0, "Timespec12sub_timespec": 0x5c84210,
    "freezes5apply": 0x56186c0, "3ActNt": 0x5b1d0f0, "freezes3Row": 0x5b232a0,
    "freezes4Hist": 0x4f33990, "freezes7Outcomedd": 0x4f31f60, "freezes7OutcomeEB": 0x4f30fd0,
    "freezes9w_4fcb590": 0x4f32fa0, "freezes4Item": 0x5b20c00, "freezes5Saved": 0x4f35280,
    "freezes2Ev": 0x4f2fd70, "_Unwind_Resume": 0x63f0a50,
}
SLOTS = {
    "19lock_exclusive_slow": (0x64e0ff0, 0x5bb2440), "21unlock_exclusive_slow": (0x64e1000, 0x5bb35f0),
    "_rjem_sdallocx": (0x64df4a0, 0x635de30), "sample_one_in": (0x64e1028, 0x1562120),
    "sampler5drain": (0x64e70a0, 0x47718a0), "sampler4MODE": (0x64e0918, 0x64f06c0),
    "Once4call": (0x64df9f0, 0x5c87d50), "9lock_slow": (0x64e01f8, 0x5bb59d0),
    "11unlock_slow": (0x64e0f38, 0x5bb5650), "5panic": (0x64df730, 0x1680e60),
    "16panic_in_cleanup": (0x64df4c0, 0x1680cab),
}
DATA = {
    ".LCPI1_0": 0x451210, ".LCPI1_1": 0x450170, ".LCPI1_2": 0x458d50,
    ".LCPI1_3": 0x459010, ".LCPI1_4": 0x459608, "lock6REPORT": 0x64f01c0,
    "c2243fcf8723e8492b1badbdc26e8493.0": 0x63fe250, "c2243fcf8723e8492b1badbdc26e8493.2": 0x63fe278,
    "e6bc69a9c826d7073ed9a57e6cf91968.0": 0x6411220, "e6bc69a9c826d7073ed9a57e6cf91968.2": 0x6411248,
    "0576c1b23accf4e4d83d091375638392.0": 0x929b14, "0576c1b23accf4e4d83d091375638392.2": 0x64aa278,
}


def stable(item):
    return C["stable_names"]({"writer": item})["writer"]


def build(folder):
    require(stable(V["build"](folder)) == stable(PLAIN), "unmodified Rust baseline")
    obj = U.Object(B["compile_writer"](folder))
    func, = [f for f in obj.functions() if B["WRITER"] in f[0][0]]
    return dict(W["function"](obj, func), unwind=W["unwind"](obj.frame(func[1], func[2])))


def decode(image, target):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    fields, count = {}, 0
    for op in md.disasm(target, START):
        count += 1
        if op.mnemonic == "call" and op.operands[0].type == capstone.CS_OP_IMM:
            dest = op.operands[0].imm
            require(op.imm_size == 4 and (dest in image.fdes or dest == DIRECT["_Unwind_Resume"]), "call")
            fields[op.address-START+op.imm_offset] = (4, dest)
        elif any(o.type == capstone.CS_OP_MEM and o.mem.base == capstone.x86.X86_REG_RIP
                 for o in op.operands):
            # Some Capstone SSE forms report a two-byte displacement.
            require(struct.unpack_from("<i", op.bytes, op.disp_offset)[0] == op.disp, "RIP displacement")
            dest = op.address+op.size+op.disp
            fields[op.address-START+op.disp_offset] = (9 if dest in image.slots and
                any(slot == dest for slot, _ in SLOTS.values()) else 2, dest)
    require(count == 443 and op.address+op.size == START+SIZE and len(fields) == 70, "decode")
    return fields


def check_callers(image):
    for start, site, dest in ((0x5a6e1e0, 0x5a6ea10, 0x4f122c0),
                              (0x4f122c0, 0x4f1234c, START),
                              (0x4f122c0, 0x4f12b02, START)):
        opcode, delta = struct.unpack("<Bi", image.body(site, 5))
        require(start <= site and site+5 <= image.fdes[start]["end"] and opcode == 0xe8
                and site+5+delta == dest, "caller")


def place(image, item):
    check_callers(image)
    target = image.body(START, SIZE)
    body = bytearray.fromhex(item["body"])
    require(len(body) == SIZE and item["unwind"] == W["unwind"](image.frame(START))
            and image.fdes[START]["end"] == START+SIZE, "extent or unwind")
    require(stable(item)["name"] == stable(PLAIN)["name"], "writer symbol")
    for name, (slot, actual) in SLOTS.items():
        require(image.slots[slot] == hex(actual) and
                (name == "sampler4MODE" or actual in image.fdes), "slot " + name)
    decoded = decode(image, target)
    bindings = {2: DATA, 4: DIRECT, 9: {name: v[0] for name, v in SLOTS.items()}}
    prior = stable(PLAIN)["fields"]
    rows, used, end = [], set(), 0
    for row, old, field in zip(stable(item)["fields"], prior, decoded, strict=True):
        at, kind, add, symbol = (row[k] for k in ("offset", "kind", "addend", "symbol"))
        require(dict(row, offset=old["offset"]) == old, "symbol, kind or addend")
        require(at == field and end <= at <= SIZE-4 and body[at:at+4] == bytes(4), "field position")
        address, = [value for name, value in bindings[kind].items() if name in symbol]
        require(decoded[at] == (kind, address+add+4), "binding")
        struct.pack_into("<i", body, at, address+add-START-at)
        rows.append(dict(row, address=address))
        used.add(address)
        end = at+4
    require(len(used) == 36 and body == target, "placed bytes")
    return bytes(body), dict(start=hex(START), length=SIZE, sha256=sha256(body).hexdigest(),
                             fields=rows, fixed_equal=SIZE-4*len(rows),
                             raw_differences=[i for i, (a, b) in enumerate(
                                 zip(bytes.fromhex(item["body"]), target)) if a != b])


def replay(image, item, body):
    virtual = V["x"].load_image()
    node, rust, prior = [V["Replay"](virtual, *entry, old=i == 2)
                         for i, entry in enumerate(V["programs"](image, item))]
    cases = V["compare"](node, rust, prior)
    require(cases == [json.loads(line) for line in (PREV/"cases.jsonl").read_bytes().splitlines()],
            "unwind replay")
    result = L["Result"](virtual, body, L["NODE"])
    rows = (V["LAYOUT"]/"cases.jsonl").read_bytes().splitlines()
    for row in rows:
        first, second, fill, output, _ = json.loads(row)
        actual = result.project(first, second, fill, V["HEADER"])
        require(actual == (None if output is None else V["HEADER"] + bytes.fromhex(output)[24:]),
                "return projection")
    return [len(rows), len(cases), sum(len(r[-1]) for r in cases)]


def main():
    check_manifest()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    (ROOT / "work").mkdir(exist_ok=True)
    with TemporaryDirectory(dir=ROOT / "work") as folder:
        item = build(Path(folder))
    image = U.load_target()
    body, row = place(image, item)
    counts = replay(image, item, body)
    require(counts == [168, 60, 188], "case counts")
    records = HERE / "records.json"
    if args.write:
        records.write_text(json.dumps(dict(target_sha256=U.SHA256, compiler=item, records=[row],
                                           replay=counts), indent=2)+"\n")
        (HERE / "placed.bin").write_bytes(body)
    saved = json.loads(records.read_bytes())
    require(saved["target_sha256"] == U.SHA256 and stable(saved["compiler"]) == stable(item)
            and saved["records"] == [row] and saved["replay"] == counts
            and (HERE/"placed.bin").read_bytes() == body, "saved comparison")
    print("Linux x86-64 node #115", U.SHA256)
    print(hex(START), "raw equal", SIZE-len(row["raw_differences"]), "fixed equal", row["fixed_equal"],
          "placed equal", len(body), "unwind equal, 70 fields, 46 calls")
    print("return projections, first failures, nested failures", counts)


if __name__ == "__main__":
    main()
