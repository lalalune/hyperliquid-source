"""Separate std cleanup witnesses. These functions receive no registry credit."""
from pathlib import Path
import sys

from census import GOT, v


def main(first, second):
    assert __debug__
    t = v.state.Target()
    assert v.sha(t.raw) == v.SHA
    print("#115", v.SHA)
    frames = {f["start"]: f for f in v.eh_frame_records(t.raw)[1]}
    for config in ("4-60", "5-60", "5-65"):
        funcs = {}
        for p in sorted((Path(first)/config).glob("*.o")):
            q = Path(second)/config/p.name
            assert not p.samefile(q) and p.read_bytes() == q.read_bytes()
            print("equal", p.name, v.sha(p.read_bytes()))
            obj = v.state.Obj(p)
            for fn in obj.funcs:
                if fn[0] in funcs:
                    raise ValueError(
                        f"duplicate function {fn[0]} in {p.name}; "
                        "refusing to overwrite the earlier definition")
                funcs[fn[0]] = (obj, fn)
        symbol, = [s for s in funcs if "5alloc3vec" in s and "4Drop4drop" in s]
        obj, fn = funcs[symbol]
        a = 0x23280f0
        assert len(fn[1]) == frames[a]["end"]-a == 308
        if config == "4-60":
            mask = {x+i for x, *_ in fn[2] for i in range(4)}
            bad = [i for i, (x, y) in enumerate(zip(fn[1], t.read(a, 308))) if x != y and i not in mask]
            assert len(bad) == 108 and bad[0] == 103
            print("four units", v.sha(fn[1]), "unmasked differences", bad)
            continue
        assert obj == funcs[fn[2][2][2].name][0]
        row = funcs[fn[2][2][2].name][1]
        iterator = fn[2][1][2].name
        assert iterator == row[2][1][2].name and "10dying_next" in iterator
        _, code, fields, _, _ = funcs[iterator][1]
        assert t.fde[0x24465c0]-0x24465c0 == 938
        if config == "5-65":
            assert len(code) == 938
            mask = {x+i for x, *_ in fields for i in range(4)}
            target = t.read(0x24465c0, 938)
            bad = [i for i, (x, y) in enumerate(zip(code, target)) if x != y and i not in mask]
            assert len(bad) == 766
            print("iterator at limit 65", iterator, v.sha(code), v.sha(target), len(bad), bad[:12])
        else:
            assert len(code) == 671
            print("iterator extent mismatch", iterator, 671, 938)
        for start, body, edges in (
            (a, fn, [0x64df4a0, 0x24465c0, 0x22fdd80, 0x63f0a50, 0x64df4c0]),
            (0x22fdd80, row, [0x64df4a0, 0x24465c0]),
        ):
            name, code, fields, idx, offset = body
            n = len(code)
            frame = frames[start]
            assert start+n == t.fde[start] == frame["end"] and offset == 0
            rels = []
            for (x, k, s, d), dest in zip(fields, edges, strict=True):
                assert d == -4 and k in (4, 9)
                assert start+x+4+v.i32(t.read(start+x, 4), 0) == dest
                if k == 9:
                    assert t.rel[dest] == GOT[dest]
                print(hex(start), hex(x), k, d, hex(dest), s.name)
                rels.append(dict(offset=x, width=4, kind=k, addend=d))
            stats = v.compare(code, t.read(start, n), rels)
            assert stats["relocation_qualified"]
            print(name, v.sha(code), stats)
            eh, = [i for i, s in enumerate(obj.sections) if s.name == ".eh_frame"]
            b = obj.bytes(eh)
            p, = [x-8 for x, (k, s, d) in obj.relocs[eh].items()
                  if k == 2 and s["st_shndx"] == idx and d == 0]
            q = frame["fde"]
            assert b[p+12:p+17] == t.raw[q+12:q+17]
            shift = 17 + b[p+16]
            left = b[p+shift:p+4+v.i32(b, p)]
            right = t.raw[q+shift:q+4+v.i32(t.raw, q)]
            assert left.rstrip(b"\0") == right.rstrip(b"\0")
            print("CFI object", left.hex(), "ELF", right.hex())
            if start == a:
                k, s, d = obj.relocs[eh][p+17]
                assert (k, d, shift) == (2, 0, 21)
                lsda = obj.bytes(s["st_shndx"])
                assert lsda and lsda == t.raw[frame["lsda"]:frame["lsda"]+len(lsda)]
                print("LSDA", len(lsda), lsda.hex())
            else:
                assert shift == 17


if __name__ == "__main__":
    main(*sys.argv[1:])
