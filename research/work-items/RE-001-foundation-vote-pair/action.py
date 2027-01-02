"""Follow both readers and both drops from the same tuple after refining vote layouts."""
from pathlib import Path
import subprocess
import sys

import census as c

v = c.v


def stage(h):
    subprocess.run([sys.executable, c.PACKET / "stage.py", h], check=True)
    p = h / "l/src/votes.rs"
    prefix, variants = p.read_text().split("votes! {")
    # Follow the sharing pattern in src/node115-alt-trading-action-deserialize/src/vote_global.rs.
    for name in ("Ff", "Hhh"):
        old = name + "(Option<Un<DurationString>>)"
        if not (variants.count(old) == 1):
            raise AssertionError()
        variants = variants.replace(old, name + "(Option<UnvalidatedString>)")
    if not (variants.count("d: Option<String>") == 5):
        raise AssertionError()
    variants = variants.replace("d: Option<String>", "d: Option<UnvalidatedString>")
    old = "Ggg(UnvalidatedMap<String, Option<String>>)"
    if not (variants.count(old) == 1):
        raise AssertionError()
    variants = variants.replace(old, "Ggg(UnvalidatedMap<UnvalidatedString, Option<String>>)")
    p.write_text(prefix + "votes! {" + variants)


def dispatch(obj, fn):
    x, k, sym, d = fn[2][0]
    if not ((x, k, d) == (33, 2, -4)):
        raise AssertionError()
    items = []
    for offset, (kind, arm, delta) in sorted(obj.relocs[sym["st_shndx"]].items()):
        if not (kind == 2 and offset == 4*len(items) and arm["st_shndx"] == fn[3]):
            raise AssertionError()
        items.append(arm["st_value"]+delta-offset)
    if not (len(items) == 110 and all(0 <= i < len(fn[1]) for i in items)):
        raise AssertionError()
    return items


def check(first, second, baseline):
    if not (__debug__ and len({p.resolve() for p in (first, second, baseline)}) == 3):
        raise AssertionError()
    t = v.state.Target()
    if not (v.sha(t.raw) == v.SHA):
        raise AssertionError()
    print("node #115", v.SHA)
    print(subprocess.check_output(["rustc", "+1.95.0", "-vV"], text=True).strip())
    frames = {f["start"]: f for f in v.eh_frame_records(t.raw)[1]}
    base = v.state.Obj(v.unit(baseline, "00"))
    for unit in ("00", "08", "11", "14"):
        p, q = v.unit(first, unit), v.unit(second, unit)
        if not (not p.samefile(q) and p.read_bytes() == q.read_bytes()):
            raise AssertionError()
        print("equal objects", unit, v.sha(p.read_bytes()))
    obj, enum, other = (v.state.Obj(v.unit(first, unit)) for unit in ("00", "11", "14"))
    reader, result = c.select(obj, 1074), c.select(obj, 136)
    action = c.child(obj, reader, 10)
    if not (c.child(obj, result, 2)[0] == action[0]):
        raise AssertionError()
    if not (c.child(obj, reader, 34)[0] == c.child(obj, reader, 37)[0] == result[0]):
        raise AssertionError()
    if not (c.child(obj, reader, 18)[0] == c.child(obj, result, 3)[0]):
        raise AssertionError()
    for a, f in ((c.READER, reader), (c.RESULT, result)):
        control = c.select(base, len(f[1]))
        if not (f[1] == control[1]):
            raise AssertionError()
        if not ([(x, k, d) for x, k, _, d in f[2]] == [(x, k, d) for x, k, _, d in control[2]]):
            raise AssertionError()
        if not ([a+x+4+v.i32(t.read(a+x, 4), 0) for x, *_ in f[2]] == c.EDGES[a]):
            raise AssertionError()
    old = c.child(base, c.select(base, 1074), 10)
    start = 0x1db1b80
    table = start + 37 + v.i32(t.read(start+33, 4), 0)
    if not (table == 0x5cf618):
        raise AssertionError()
    arms = [table + v.i32(t.read(table+i*4, 4), 0) - start for i in range(110)]
    before = dispatch(base, old)
    if not (len(old[1]) == 790 and len(action[1]) == 779):
        raise AssertionError()
    if not (before[100] == before[102] == before[109] and before[54] != before[64]):
        raise AssertionError()
    if not (arms[100] != arms[102] == arms[109] and len({arms[i] for i in (54,64,65,66,67,68,101)}) == 1):
        raise AssertionError()
    emitted = dispatch(obj, action)
    if not (emitted == arms):
        raise AssertionError()
    swapped = arms.copy()
    swapped[100] = swapped[102]
    if not (swapped != emitted):
        raise AssertionError()
    print("rejected dispatch alias 100 -> 102")
    print("control", v.sha(old[1]), before)
    print("target and rebuilt offsets", arms)
    for a, owner, f in [(c.READER, obj, reader), (c.RESULT, obj, result),
                        (start, obj, action), (0x1d9f610, obj, c.child(obj, reader, 18)),
                        (0x1eaa1c0, obj, c.child(obj, reader, 6)),
                        (0x2943460, enum, c.child(obj, reader, 3, enum))]:
        n = len(f[1])
        if not (frames[a]["end"] == t.fde[a] == a+n):
            raise AssertionError()
        mask = [dict(offset=x, width=4, kind=k, addend=d) for x, k, _, d in f[2]]
        stats = v.compare(f[1], t.read(a, n), mask)
        if not (stats["relocation_qualified"]):
            raise AssertionError()
        counts, errors, _ = v.state.operand_check(t, owner, f, a)
        if not (not errors):
            raise AssertionError(errors)
        print(hex(a), f[0], v.sha(f[1]), n, stats["raw_equal_bytes"],
              stats["equal_non_relocation_bytes"], counts)
        v.unwind(owner, f, t, frames[a])
        if a == start:
            if not ((stats["raw_equal_bytes"], stats["equal_non_relocation_bytes"]) == (664, 651)):
                raise AssertionError()
            print(stats["raw_difference_offsets"])
            bindings = {}
            for x, k, s, d in f[2]:
                if not (k in (2, 4, 9) and d == -4):
                    raise AssertionError()
                dest = a+x+4+v.i32(t.read(a+x, 4), 0)
                if k == 9:
                    if not (t.rel[dest] == v.GOT[dest]):
                        raise AssertionError()
                else:
                    if not (dest in frames or dest in (table, 0x63f0a50)):
                        raise AssertionError()
                label = s.name or obj.sections[s["st_shndx"]].name
                if not (bindings.setdefault(label, dest) == dest):
                    raise AssertionError()
                print(hex(x), k, d, hex(dest), label)
    c.data(t, obj, other, reader[2][8][2], 0x64210f8)
    state = c.child(obj, reader, 18)
    trees = v.state.Obj(v.unit(first, "08"))
    for i, addr, owner, size in [(1, 0x244be40, trees, 958), (3, 0x2447f90, trees, 938),
                                 (4, 0x1d92aa0, obj, 171)]:
        x = state[2][i][0]
        if not (0x1d9f610+x+4+v.i32(t.read(0x1d9f610+x, 4), 0) == addr):
            raise AssertionError()
        f = c.child(obj, state, i, owner)
        if not (len(f[1]) == size and frames[addr]["end"] == t.fde[addr]):
            raise AssertionError()
        print("state edge", hex(addr), f[0], v.sha(f[1]), size, t.fde[addr]-addr)
        if addr == 0x244be40:
            if not (size != t.fde[addr]-addr == 938):
                raise AssertionError()
            continue
        if not (size == t.fde[addr]-addr):
            raise AssertionError()
        mask = [dict(offset=x, width=4, kind=k, addend=d) for x, k, _, d in f[2]]
        stats = v.compare(f[1], t.read(addr, size), mask)
        print(stats)
        if addr == 0x2447f90:
            if not (not stats["relocation_qualified"] and stats["equal_non_relocation_bytes"] == 140):
                raise AssertionError()
        else:
            if not (stats["relocation_qualified"] and stats["equal_non_relocation_bytes"] == 163):
                raise AssertionError()


if __name__ == "__main__":
    if sys.argv[1] == "--stage":
        stage(Path(sys.argv[2]))
    else:
        check(*map(Path, sys.argv[1:]))
