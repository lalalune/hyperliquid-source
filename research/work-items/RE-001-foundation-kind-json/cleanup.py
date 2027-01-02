"""Separate std cleanup witnesses. These functions receive no registry credit."""
from pathlib import Path
import sys

from census import GOT, v


def main(first, second):
    if not (__debug__):
        raise AssertionError()
    t = v.state.Target()
    if not (v.sha(t.raw) == v.SHA):
        raise AssertionError()
    print("#115", v.SHA)
    frames = {f["start"]: f for f in v.eh_frame_records(t.raw)[1]}
    for config in ("4-60", "5-60", "5-65"):
        funcs = {}
        for p in sorted((Path(first)/config).glob("*.o")):
            q = Path(second)/config/p.name
            if not (not p.samefile(q) and p.read_bytes() == q.read_bytes()):
                raise AssertionError()
            print("equal", p.name, v.sha(p.read_bytes()))
            obj = v.state.Obj(p)
            funcs.update({fn[0]: (obj, fn) for fn in obj.funcs})
        symbol, = [s for s in funcs if "5alloc3vec" in s and "4Drop4drop" in s]
        obj, fn = funcs[symbol]
        a = 0x23280f0
        if not (len(fn[1]) == frames[a]["end"]-a == 308):
            raise AssertionError()
        if config == "4-60":
            mask = {x+i for x, *_ in fn[2] for i in range(4)}
            bad = [i for i, (x, y) in enumerate(zip(fn[1], t.read(a, 308))) if x != y and i not in mask]
            if not (len(bad) == 108 and bad[0] == 103):
                raise AssertionError()
            print("four units", v.sha(fn[1]), "unmasked differences", bad)
            continue
        if not (obj == funcs[fn[2][2][2].name][0]):
            raise AssertionError()
        row = funcs[fn[2][2][2].name][1]
        iterator = fn[2][1][2].name
        if not (iterator == row[2][1][2].name and "10dying_next" in iterator):
            raise AssertionError()
        _, code, fields, _, _ = funcs[iterator][1]
        if not (t.fde[0x24465c0]-0x24465c0 == 938):
            raise AssertionError()
        if config == "5-65":
            if not (len(code) == 938):
                raise AssertionError()
            mask = {x+i for x, *_ in fields for i in range(4)}
            target = t.read(0x24465c0, 938)
            bad = [i for i, (x, y) in enumerate(zip(code, target)) if x != y and i not in mask]
            if not (len(bad) == 766):
                raise AssertionError()
            print("iterator at limit 65", iterator, v.sha(code), v.sha(target), len(bad), bad[:12])
        else:
            if not (len(code) == 671):
                raise AssertionError()
            print("iterator extent mismatch", iterator, 671, 938)
        for start, body, edges in (
            (a, fn, [0x64df4a0, 0x24465c0, 0x22fdd80, 0x63f0a50, 0x64df4c0]),
            (0x22fdd80, row, [0x64df4a0, 0x24465c0]),
        ):
            name, code, fields, idx, offset = body
            n = len(code)
            frame = frames[start]
            if not (start+n == t.fde[start] == frame["end"] and offset == 0):
                raise AssertionError()
            rels = []
            for (x, k, s, d), dest in zip(fields, edges, strict=True):
                if not (d == -4 and k in (4, 9)):
                    raise AssertionError()
                if not (start+x+4+v.i32(t.read(start+x, 4), 0) == dest):
                    raise AssertionError()
                if k == 9:
                    if not (t.rel[dest] == GOT[dest]):
                        raise AssertionError()
                print(hex(start), hex(x), k, d, hex(dest), s.name)
                rels.append(dict(offset=x, width=4, kind=k, addend=d))
            stats = v.compare(code, t.read(start, n), rels)
            if not (stats["relocation_qualified"]):
                raise AssertionError()
            print(name, v.sha(code), stats)
            eh, = [i for i, s in enumerate(obj.sections) if s.name == ".eh_frame"]
            b = obj.bytes(eh)
            p, = [x-8 for x, (k, s, d) in obj.relocs[eh].items()
                  if k == 2 and s["st_shndx"] == idx and d == 0]
            q = frame["fde"]
            if not (b[p+12:p+17] == t.raw[q+12:q+17]):
                raise AssertionError()
            shift = 17 + b[p+16]
            left = b[p+shift:p+4+v.i32(b, p)]
            right = t.raw[q+shift:q+4+v.i32(t.raw, q)]
            if not (left.rstrip(b"\0") == right.rstrip(b"\0")):
                raise AssertionError()
            print("CFI object", left.hex(), "ELF", right.hex())
            if start == a:
                k, s, d = obj.relocs[eh][p+17]
                if not ((k, d, shift) == (2, 0, 21)):
                    raise AssertionError()
                lsda = obj.bytes(s["st_shndx"])
                if not (lsda and lsda == t.raw[frame["lsda"]:frame["lsda"]+len(lsda)]):
                    raise AssertionError()
                print("LSDA", len(lsda), lsda.hex())
            else:
                if not (shift == 17):
                    raise AssertionError()


if __name__ == "__main__":
    main(*sys.argv[1:])
