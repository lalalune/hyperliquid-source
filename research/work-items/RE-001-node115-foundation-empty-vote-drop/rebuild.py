"""RE-001 #3906. Result cleanup for the empty vote reader."""
import argparse
import json
from pathlib import Path
import struct
import sys

P = Path(__file__).resolve().parent
sys.path.insert(0, "research/work-items/RE-008-staking-proposal-key")
import verify as key
import byte_progress

START = 0x3010b10
PARENT = 0x3304870


def load(folder):
    paths = sorted(folder.glob("vote_rows.*.rcgu.o"))
    return [(o, f) for o in map(key.state.Obj, paths) for f in o.funcs]


def select(folder):
    (o, fn), = [(o, f) for o, f in load(folder) if "13drop_in_place" in f[0]
                and "6Result" in f[0] and "5L1Map" in f[0] and "7NoVoteruE" in f[0]
                and "6decode5Error" in f[0] and "9vote_rows" in f[0]
                and "10ValueState" not in f[0]]
    return o, fn


def run(t, folder):
    o, fn = select(folder)
    name, b, f, sec, pos = fn
    if not (pos == 0 and len(b) == len(o.bytes(sec)) == t.fde[START]-START == 203):
        raise AssertionError()
    ops = key.tracker.instructions(t, START)
    native = t.read(START, len(b))
    frame = key.visitors.unwind(t, START, o, sec)
    if not (frame["lsda"] is None):
        raise AssertionError()
    fields = key.state.rows_for(fn)
    stats = byte_progress.compare(b, native, fields)
    if not (stats["relocation_qualified"] and not key.state.operand_check(t, o, fn, START)[1]):
        raise AssertionError()
    if not ([(x,k,add) for x,k,_,add in f] == [(22,2,-4),(40,4,-4),(142,9,-4),(183,4,-4)]):
        raise AssertionError()
    bases = [0x6571c4, 0x3025e80, 0x64df4a0, 0x3909ff0]
    if not (t.rel[bases[2]] == 0x635de30):
        raise AssertionError()
    placed = bytearray(b)
    children = []
    for field, (x,k,s,add), base in zip(fields, f, bases, strict=True):
        if not (key.visitors.rel(t,START+x) == base and b[x:x+4] == bytes(4)):
            raise AssertionError()
        struct.pack_into("<i",placed,x,base+add-(START+x))
        symbol = s.name or o.sections[s["st_shndx"]].name
        field["symbol"] = symbol
        if k == 9:
            if not (symbol == "_rjem_sdallocx"):
                raise AssertionError()
        if k == 4:
            child, = [g for g in o.funcs if g[0] == symbol.removeprefix(".text.")]
            if not (("2io5error5Error" if x == 40 else "8IntoIter") in child[0]):
                raise AssertionError()
            n = t.fde[base]-base
            actual = t.read(base,n)
            if not (not key.visitors.matches(child[1],actual,key.state.rows_for(child))):
                raise AssertionError()
            children.append(dict(start=base, source_bytes=len(child[1]),target_bytes=n,
                                 source_sha256=key.sha(child[1]),target_sha256=key.sha(actual)))
    if not (placed == native):
        raise AssertionError()
    table, pos, _ = o.referent(f[0][2], 0)
    if not (pos == 0 and o.bytes(table) == bytes(28) and len(o.relocs[table]) == 7):
        raise AssertionError()
    arms = []
    for i in range(0,28,4):
        k, sym, add = o.relocs[table][i]
        if not (k == 2 and sym["st_shndx"] == sec):
            raise AssertionError()
        dst = START+sym["st_value"]+add-i
        if not (dst in ops):
            raise AssertionError()
        arms.append(dst-START)
        if not (struct.pack("<i",dst-bases[0]) == t.read(bases[0]+i,4)):
            raise AssertionError()
        if not (struct.pack("<i",dst+1-bases[0]) != t.read(bases[0]+i,4)):
            raise AssertionError()
    if not (arms == [35,35,202,202,202,125,125]):
        raise AssertionError()
    if not (not key.visitors.matches(b, t.read(START+1,len(b)), fields)):
        raise AssertionError()
    if not (not key.visitors.matches(b[:-1], native, fields)):
        raise AssertionError()
    for i in range(len(f)):
        if not (not key.visitors.matches(b, native, fields[:i]+fields[i+1:])):
            raise AssertionError()
    masked = {p for x,*_ in f for p in range(x,x+4)}
    for i in range(len(b)):
        wrong = bytearray(native)
        wrong[i] ^= 1
        if not (wrong != placed and key.visitors.matches(b, wrong, fields) == (i in masked)):
            raise AssertionError()
    print(hex(START),key.sha(b),stats["raw_equal_bytes"],stats["equal_non_relocation_bytes"])
    print("arms", arms, "unwind", frame, "children", children)
    row = dict(start=START, end=t.fde[START], offset=0, component="foundation", dependency="rust-core",
               symbol="core::ptr::drop_in_place Result<L1Map<NoVoter, ()>, rmp_serde::decode::Error>",
               mangled=name, body_sha256=key.sha(b), target_body_sha256=key.sha(native),
               relocations=fields, destinations=bases, got={hex(bases[2]):t.rel[bases[2]]},
               arm_offsets=arms, unwind=frame, children=children, **stats)
    return b, dict(target_sha256=key.state.SHA, windows=[row], windows_total=1,
                   bytes_total=len(b), raw_equal_bytes=stats["raw_equal_bytes"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("dirs", nargs=3, type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    if not (__debug__ and len({d.resolve() for d in args.dirs}) == 3):
        raise AssertionError()
    t = key.state.Target()
    print("node115",key.state.SHA)
    callers = key.tracker.instructions(t, PARENT)
    for site in (0x33050a4,0x33050d1,0x33050e0):
        if not (callers[site].bytes[0] == 232 and key.visitors.rel(t, site+1) == START):
            raise AssertionError()
        print("caller", hex(PARENT), hex(site), callers[site].bytes.hex())
    pool, doc = run(t, args.dirs[0])
    if not ((pool,doc) == run(t, args.dirs[1])):
        raise AssertionError()
    _, control = select(args.dirs[2])
    if not (len(control[1]) == len(pool)):
        raise AssertionError()
    if not ([i for i,x in enumerate(pool) if control[1][i] != x] == [36,37]):
        raise AssertionError()
    if not (not key.visitors.matches(control[1], t.read(START,203),key.state.rows_for(control))):
        raise AssertionError()
    print("control",key.sha(control[1]), control[1][35:39].hex(), pool[35:39].hex())
    for name, blob in [("bodies.bin",pool),("census.json",json.dumps(doc,indent=2).encode()+b"\n")]:
        if args.write:
            (P/name).write_bytes(blob)
        if not ((P/name).read_bytes() == blob):
            raise AssertionError()
        print(name,key.sha(blob))
