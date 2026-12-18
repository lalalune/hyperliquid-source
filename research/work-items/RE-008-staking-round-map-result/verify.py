"""RE-008 #3928. Round-to-set Result cleanup. Never execute the probe or the target."""
import argparse
import json
from pathlib import Path
import runpy
import struct

HERE = Path(__file__).resolve().parent
tree = runpy.run_path(str(HERE.parent/"RE-008-staking-cstaking-drop-tree/verify.py"))
p = tree["profile"]
state, visitors, shared, sha = (p[k] for k in ("state", "visitors", "shared", "sha"))
A, PARENT = 0x2dee470, 0x2d672f0
DEST = [0x64df4a0, 0x24ffd40, 0x2483b90, 0x2df7230, 0x64df4a0, 0x64df4a0, 0x63f0a50]


def run(t, folder):
    _, funcs, _ = p["load"](folder)
    o, f = next((o, f) for name, (o, f) in funcs.items() if len(f[1]) == 300 and
                all(part in name for part in ("drop_in_place", "6Result", "5L1Map", "5Round",
                                               "8BTreeSet", "7CSigner", "10serde_json")))
    name, code, fields, sec, offset = f
    assert offset == 0 and t.fde[A] == 0x2dee59c
    ops = shared["instructions"](t, A)
    assert sum(q.size for q in ops.values()) == len(code)
    assert ops[0x2dee482].mnemonic == "jo" and ops[0x2dee482].op_str == "0x2dee4cb"
    assert ops[0x2dee484].bytes[2:] == struct.pack("<Q", 2**63+1)
    assert ops[0x2dee51a].op_str == "rbx, 5" and ops[0x2dee553].op_str == "esi, 0x28"
    callers = {}
    for root, sites, dst in [(0x1f4a3a0, [0x1f4a654, 0x1f4a8a5], PARENT),
                             (PARENT, [0x2d679bf, 0x2d679ce, 0x2d679dd, 0x2d679ec], A)]:
        instructions = shared["instructions"](t, root)
        for pc in sites:
            q = instructions[pc]
            assert q.bytes[0] == 232 and visitors.rel(t, pc+1) == dst
            callers[hex(pc)] = [hex(root), hex(t.fde[root]), q.bytes.hex(), hex(dst)]
    for pc, literal in [(0x1f4a843, b"round_to_val"), (0x1f4a902, b"initial_round")]:
        q = shared["instructions"](t, 0x1f4a3a0)[pc]
        assert q.mnemonic == "lea" and t.read(tree["v"].destination(q), len(literal)) == literal
    rows = shared["prior"]["writers"].masks(fields, code)
    native = t.read(A, len(code))
    match = visitors.matches
    hits = [a for a in t.bylen[len(code)] if match(code, t.read(a, len(code)), rows)]
    assert hits == [A] and not match(code[:-1], native, rows)
    assert not match(bytes([code[0]^1])+code[1:], native, rows)
    for shift in (-1, 1):
        assert not match(code, t.read(A+shift, len(code)), rows)
    counts, bad, _ = state.operand_check(t, o, f, A)
    assert not bad
    placed, helpers = bytearray(code), {}
    refs = {q.address+q.size-4-A: q for q in ops.values() if q.mnemonic == "call" or "rip" in q.op_str}
    assert sorted(refs) == [x for x, *_ in fields]
    for i, (r, (x, kind, s, d), dest) in enumerate(zip(rows, fields, DEST, strict=True)):
        assert not match(code, native, rows[:i]+rows[i+1:])
        assert d == -4 and code[x:x+4] == bytes(4) and visitors.rel(t, A+x) == dest
        symbol = s.name or o.sections[s["st_shndx"]].name.removeprefix(".text.")
        r.update(symbol=symbol, destination=hex(dest), instruction=refs[x].bytes.hex())
        struct.pack_into("<i", placed, x, dest-A-x-4)
        if kind == 9:
            assert symbol == "_rjem_sdallocx" and t.rel[dest] == 0x635de30
            r.update(pointee="0x635de30")
        elif dest == 0x63f0a50:
            assert kind == 4 and symbol == "_Unwind_Resume"
            assert visitors.rel(t, dest+2) == 0x64ee178
        else:
            assert kind == 4
            if isinstance(s["st_shndx"], int):
                owner = o
                child, = [fn for fn in o.funcs if fn[3] == s["st_shndx"] and fn[0] == symbol]
            else:
                owner, child = funcs[symbol]
            result = shared["helper"](t, dest, child)
            assert result["qualified"]
            helpers[hex(dest)] = dict(**result, symbol=symbol, source=child[1].hex(),
                                      unwind=tree["frame"](t, dest, owner, child[3]))
    assert placed == native and set(helpers) == {"0x24ffd40", "0x2483b90", "0x2df7230"}
    for i in range(len(code)):
        placed[i] ^= 1
        assert placed != native
        assert match(code, placed, rows) == any(x <= i < x+4 for x, *_ in fields)
        placed[i] ^= 1
    result = dict(start=A, end=t.fde[A], symbol=name, source_offset=0, source_body_sha256=sha(code),
                  target_body_sha256=sha(native), placed_sha256=sha(placed), relocations=rows,
                  raw_equal=sum(i == j for i, j in zip(code, native)), nonfield=len(code)-4*len(rows),
                  candidates=len(t.bylen[len(code)]), callers=callers, helpers=helpers,
                  operand_counts=counts, unwind=tree["frame"](t, A, o, sec))
    return result, code


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("assertions required")
    parser = argparse.ArgumentParser()
    parser.add_argument("builds", nargs=2, type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    assert args.builds[0].resolve() != args.builds[1].resolve()
    t = state.Target()
    r, body = run(t, args.builds[0])
    assert (r, body) == run(t, args.builds[1])
    census = (json.dumps(dict(target_sha256=state.SHA, records=[r]), sort_keys=True, indent=2)+"\n").encode()
    print("#115", state.SHA)
    for name, data in [("census.json", census), ("bodies.bin", body)]:
        if args.write:
            (HERE/name).write_bytes(data)
        assert (HERE/name).read_bytes() == data
        print(name, sha(data))
    print(hex(A), "of", r["candidates"], "equal raw", r["raw_equal"], "nonfield", r["nonfield"],
          "placed", len(body), r["unwind"]["fde"], r["unwind"]["lsda"])
    print("Two builds, four calls, three matching helpers and 300 bit flips verified.")
