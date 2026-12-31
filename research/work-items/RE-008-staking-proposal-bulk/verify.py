"""RE-008 #3928. Static comparison of the proposal tree builder in node #115."""
import argparse
from collections import Counter
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(Path("research/work-items/RE-008-staking-epoch-bytes").resolve()))
from check import sha, state, unwind, visitors, writers

START, END = 0x1ce0aa0, 0x1ce170e
CHAIN = (
    (0x27cb1b0, 0x27cb661, 0x27cb4e9, 0x2da7120),
    (0x2da7120, 0x2da730a, 0x2da720f, 0x23b62a0),
    (0x23b62a0, 0x23b6471, 0x23b6379, START),
)
DIRECT = {
    0x22d: ("Iterator4next", 0x266e760),
    0x609: ("8Proposal", 0x2824160),
    0x666: ("4Vote", 0x246e590),
    **{x: ("8ProposalEBI_", 0x1c5d8f0) for x in (0xc07, 0xc35, 0xc4d)},
    0xc5a: ("8Proposal", 0x1c58d50),
    0xc62: ("_Unwind_Resume", 0x63f0a50),
}
GOT = {
    "_rjem_malloc": (0x64df480, 0x6355830),
    "_rjem_sdallocx": (0x64df4a0, 0x635de30),
    "handle_alloc_error": (0x64df490, 0x141e251),
    "5panic": (0x64df730, 0x1680e60),
    "unwrap_failed": (0x64df830, 0x1680c10),
    "panic_in_cleanup": (0x64df4c0, 0x1680cab),
}
DATA = {0xb70: 0x5cd6a8, 0xb77: 0x641fa70, 0xb9b: 0x4585c0, 0xba2: 0x641fae8,
        0xbb6: 0x5cd888, 0xbbd: 0x641fbd8, 0xbe1: 0x641fb00}


def lookup(t, obj, sym, x, row):
    dest = DATA[x]
    i, pos, _ = obj.referent(sym, 0)
    data = obj.bytes(i)[pos:]
    assert data == t.read(dest, len(data))
    if data.startswith(b"assertion failed: "):
        row.update(message=data.decode())
    else:
        k, ref, add = obj.relocs[i][pos]
        j, pos, _ = obj.referent(ref, add)
        addr, size, line, column = struct.unpack("<QQII", data)
        assert (k, addr, size) == (1, 0, 91)
        path = obj.bytes(j)[pos:pos+size]
        assert path == t.read(t.rel[dest], size) and path.endswith(b"collections/btree/node.rs")
        row.update(file=path.decode(), line=line, column=column, file_va=hex(t.rel[dest]))
    return dest


def indirect(t, name, row):
    if name in ("memcpy", "memmove"):
        dst = {"memcpy": 0x64df508, "memmove": 0x64df568}[name]
        off, size = t.sec[".rela.dyn"][1:3]
        (_, info, add), = [r for r in struct.iter_unpack("<QQq", t.raw[off:off+size]) if r[0] == dst]
        assert (info & 0xffffffff, add) == (6, 0)
        string, = struct.unpack_from("<I", t.raw, t.sec[".dynsym"][1]+24*(info >> 32))
        assert t.read(t.sec[".dynstr"][0]+string, len(name)+1) == name.encode()+b"\0"
        row.update(dynamic_symbol=info >> 32)
    else:
        (dst, va), = [v for suffix, v in GOT.items() if name.endswith(suffix)]
        assert t.rel[dst] == va
        row.update(pointee=hex(va))
    return dst


def find(folder, key):
    path, = (folder / "x86_64-unknown-linux-gnu/release/deps").glob(
        "alt_state_decode_bin-*.alt_state_decode.*-cgu.01.rcgu.o.rcgu.o")
    obj = state.Obj(path)
    fn, = [f for f in obj.funcs if all(s in f[0] for s in ("9bulk_push", key, "8Proposal"))]
    return obj, fn


def compare(t, folder):
    obj, (name, code, fields, sec, pos) = find(folder, "6Hash32")
    assert pos == 0 and t.fde[START] == START+len(code) == END and t.read(END, 1) == b"\xcc"
    for a, end, site, target in CHAIN:
        assert t.fde[a] == end and writers.tracker.instructions(t, a)[site].bytes[0] == 232
        assert visitors.rel(t, site+1) == target
    reader = writers.tracker.instructions(t, CHAIN[0][0])
    assert reader[0x27cb28b].mnemonic == "lea" and visitors.rel(t, 0x27cb28e) == 0x459370
    assert reader[0x27cb2c8].bytes[0] == 232 and visitors.rel(t, 0x27cb2c9) == 0x1ad6690
    assert bytes(reader[0x27cb254].bytes) == bytes.fromhex("baa0000000")
    assert t.read(0x459370, 8) == b"L1TxHash"
    native = t.read(START, len(code))
    rows = writers.masks(fields, code)
    assert Counter(k for _, k, *_ in fields) == {2: 7, 4: 8, 9: 21}
    hits = sorted(a for a in t.bylen[len(code)] if visitors.matches(code, t.read(a, len(code)), rows))
    assert hits == [START, 0x4cc5e00]
    instructions = writers.tracker.instructions(t, START)
    operands = [op.address + op.size - 4 - START for op in instructions.values()
                if op.bytes[0] == 0xe8 or "rip" in op.op_str]
    indirect_calls = {hex(pc): op.op_str for pc, op in instructions.items()
                      if op.mnemonic == "call" and op.bytes[0] != 0xe8 and "rip" not in op.op_str}
    assert indirect_calls == {"0x1ce0d9d": "rbx", "0x1ce0ded": "rbx", "0x1ce0e25": "rbx",
                              "0x1ce1256": "r14", "0x1ce127b": "rcx"}
    assert operands == [x for x, *_ in fields]
    paths = sorted(folder.glob("x86_64-unknown-linux-gnu/release/deps/"
                               "alt_state_decode_bin-*.alt_state_decode.*.rcgu.o.rcgu.o"))
    assert len(paths) == 16
    funcs = {fn[0]: fn for path in paths for fn in state.Obj(path).funcs}
    funcs.update({fn[0]: fn for fn in obj.funcs})
    helpers = {}
    placed = bytearray(code)
    for row, (x, k, sym, add) in zip(rows, fields, strict=True):
        label = sym.name or obj.sections[sym["st_shndx"]].name.removeprefix(".text.")
        if k == 2:
            dst = lookup(t, obj, sym, x, row)
        elif k == 4:
            key, dst = DIRECT[x]
            assert key in label and (dst in t.fde or label == "_Unwind_Resume")
            if dst in t.fde:
                _, body, relocs, _, _ = funcs[label]
                target = t.read(dst, t.fde[dst] - dst)
                masks = writers.masks(relocs, body)
                match = visitors.matches(body, target, masks)
                assert match == (dst != 0x246e590)
                helpers[hex(dst)] = dict(compiled=len(body), target=len(target),
                                         source_sha256=sha(body), target_sha256=sha(target),
                                         masked_equal=match, relocations=masks)
            else:
                assert t.read(dst, 2) == b"\xff\x25"
        else:
            dst = indirect(t, label, row)
        row.update(symbol=label, destination=hex(dst))
        struct.pack_into("<i", placed, x, dst+add-START-x)
    assert len(helpers) == 5 and placed == native
    for i in range(len(rows)):
        assert not visitors.matches(code, native, rows[:i]+rows[i+1:])
    for delta in [-1, 1]:
        assert not visitors.matches(code, t.read(START+delta, len(code)), rows)
    assert not visitors.matches(code[:-1], native, rows)
    wrong = placed.copy()
    struct.pack_into("<i", wrong, 0x108, 0x64df568-START-0x108-4)
    assert wrong != native and visitors.matches(code, wrong, rows)
    masked = {x+i for x, *_ in fields for i in range(4)}
    assert len(masked) == 144
    for i in range(len(code)):
        wrong = placed.copy()
        wrong[i] ^= 1
        assert wrong != native and visitors.matches(code, wrong, rows) == (i in masked)
    return code, dict(start=START, end=END, source_offset=0, symbol=name, source_body_sha256=sha(code),
                      target_body_sha256=sha(native), placed_sha256=sha(placed), raw=native.hex(),
                      candidates=len(t.bylen[len(code)]), hits=list(map(hex, hits)),
                      raw_equal=sum(a == b for a, b in zip(native, code)), relocations=rows,
                      helpers=helpers, indirect_calls=indirect_calls,
                      unwind=unwind(t, START, obj, sec))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("builds", nargs=3, type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    t = state.Target()
    code, record = compare(t, args.builds[0])
    assert (code, record) == compare(t, args.builds[1])
    control = find(args.builds[2], "4User")[1][1]
    assert len(control) != len(code)
    for addr, helper in record["helpers"].items():
        print(addr, helper["compiled"], helper["target"], "masked equal", helper["masked_equal"])
    report = dict(target_sha256=state.SHA, records=[record], user_control=control.hex())
    for file, data in [("census.json", (json.dumps(report, indent=2, sort_keys=True)+"\n").encode()), ("bodies.bin", code)]:
        if args.write:
            (HERE/file).write_bytes(data)
        assert (HERE/file).read_bytes() == data
        print(file, sha(data))
    print("node #115", state.SHA)
    print(hex(START), record["raw_equal"], "raw, 3038 unmasked equal, 3182 placed")
    print("Two builds agree. User control", len(control), "Wrong slot, boundary and bit checks passed.")
