"""Check two complete ABCI receiver descriptors in a linked Alloy Bytes build."""
import json
import struct
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from drops import c, compare, timer, PLT

HERE = Path(__file__).resolve().parent
TABLES = {
    0x648a270: (0x44dd420, 0x459ca50, 0x459c7e0),
    0x648dda8: (0x44e1ab0, 0x141bed0, 0x141bec0),
}
APPEND, LEAF = 0x141a8c0, 0x141a020
SLOTS = {
    "write_all_cold": (0x64df4a8, 0x141adb0),
    "Display": (0x64df4b0, 0x5ca84b0),
    "__eprint": (0x64df4b8, 0x5c9b900),
    "panic_in_cleanup": (0x64df4c0, 0x1680cab),
    "_rjem_malloc": (0x64df480, 0x6355830),
    "Platform6detect": (0x64df488, 0x160bee0),
    "handle_alloc_error": (0x64df490, 0x141e251),
    "12handle_error": (0x64df498, 0x141e264),
    "_rjem_sdallocx": (0x64df4a0, 0x635de30),
    "constructor4leaf": (0x64df4f8, LEAF),
}


def check(directory):
    if not (__debug__):
        raise AssertionError()
    img = c.Image(c.TARGET.read_bytes())
    if not (c.sha(img.data) == c.SHA):
        raise AssertionError()
    node = c.load(c.TARGET)
    lib = c.load(directory / "libouter.so")
    native, linked = timer.imports(node), timer.imports(lib)
    timer.plt(node, PLT, native)
    frames = {r["start"]: r for r in c.eh_frame_records(img.data)[1]}
    funcs = {s.name: (s["st_value"], s["st_size"]) for s in lib.get_section_by_name(".symtab").iter_symbols()
             if s["st_info"]["type"] == "STT_FUNC" and s["st_size"]}
    rel = {r["r_offset"]: r["r_addend"] for r in lib.get_section_by_name(".rela.dyn").iter_relocations()
           if r["r_info_type"] == 8}

    def read(pc, n):
        return timer.fetch(lib, pc, n)

    def target(a, n):
        return c.read(img, a, n)

    def unit(name):
        path, = directory.glob(f"outer.{name}.*rcgu.o")
        return c.load(path)

    obj = unit("label")
    ctor = unit("constructor")
    start, size = funcs["label"]
    root = obj.get_section_by_name(".text.label")
    (off, kind, add, name), = c.raw(obj, root)["fields"]
    if not ((off, kind, add, size) == (6, 2, -4, 11)):
        raise AssertionError()
    if not (root.data() == bytes.fromhex("4889f8488d1500000000c3")):
        raise AssertionError()
    code = read(start, size)
    if not (code[:6]+code[10:] == root.data()[:6]+root.data()[10:]):
        raise AssertionError()
    base = c.dest(code, start, off)
    vtable = obj.get_section_by_name(name)
    header = struct.pack("<5Q", 0, 32, 8, 0, 0)
    if not (read(base, 40) == vtable.data() == header):
        raise AssertionError()
    entries = c.raw(obj, vtable)["fields"]
    if not ([v[:3] for v in entries] == [[0,1,0],[24,1,0],[32,1,0]]):
        raise AssertionError()
    symbols = [s for o,k,ad,s in entries]
    for (o,k,ad,s), frag in zip(entries, ("52drop_in_place","5visit17","5fresh17"), strict=True):
        if not ("alloy_primitives..bytes_..Bytes" in s and frag in s):
            raise AssertionError()
        if not (rel[base+o] == funcs[s][0]):
            raise AssertionError()
    append, = [s for s in funcs if "5label6append17" in s]
    leaf, = [s for s in funcs if "constructor4leaf17" in s]
    bodies = {APPEND: append, LEAF: leaf}
    print("node 115", c.SHA)
    for a, triple in TABLES.items():
        def valid(raw, pointers):
            return raw == header and tuple(pointers) == triple
        raw = target(a, 40)
        actual = [img.relative[a+o] for o, *_ in entries]
        if not (valid(raw, actual)):
            raise AssertionError()
        if not (not valid(raw, [actual[0],actual[2],actual[1]])):
            raise AssertionError()
        for other in TABLES.values():
            if other != triple:
                for i in range(3):
                    if not (not valid(raw, actual[:i]+[other[i]]+actual[i+1:])):
                        raise AssertionError()
        if not (all(not valid(raw[:i]+bytes([q^1])+raw[i+1:], actual) for i,q in enumerate(raw))):
            raise AssertionError()
        bodies.update(zip(triple, symbols, strict=True))
        print(hex(a), *(hex(v) for v in triple))

    rows = {}
    count = Counter()
    if not (len(bodies) == 8):
        raise AssertionError()
    for a, sym in sorted(bodies.items()):
        o = ctor if a == LEAF else obj
        section = o.get_section_by_name(".text."+sym)
        pc, n = funcs[sym]
        st, = [s for s in o.get_section_by_name(".symtab").iter_symbols() if s.name == sym]
        if not (st["st_info"]["type"] == "STT_FUNC" and st["st_value"] == 0):
            raise AssertionError()
        if not (st["st_size"] == section.data_size == n == frames[a]["end"]-a):
            raise AssertionError()
        b, y, t = section.data(), read(pc, n), target(a, n)
        fields = []
        for off, kind, add, s in c.raw(o, section)["fields"]:
            x, d = c.dest(y, pc, off), c.dest(t, a, off)
            if not (b[off:off+4] == bytes(4)):
                raise AssertionError()
            if not (add == (12 if (a,off) == (LEAF,66) else -4)):
                raise AssertionError()
            data = None
            if kind == 2:
                if not ((a,off,d) in ((LEAF,51,0x457ae0),(LEAF,66,0x457af0),
                                     (APPEND,160,0x44a79d),(APPEND,236,0x44a79d))):
                    raise AssertionError()
                data = read(x, 17 if a == APPEND else 16)
                if not (data == target(d,len(data))):
                    raise AssertionError()
                if a == APPEND:
                    if not (data == b"\x0chash error: \xc0\x01\n\0"):
                        raise AssertionError()
            elif kind == 9 and s == "memcpy":
                if not (d == 0x64df508 and native[d] == linked[x] == (6, s)):
                    raise AssertionError()
            elif kind == 9:
                slot, = [slot for tag,slot in SLOTS.items() if tag in s]
                if not ((d,img.relative[d]) == slot and rel[x] == funcs[s][0]):
                    raise AssertionError()
                if s == leaf:
                    if not (a in {v[2] for v in TABLES.values()} and off == 2):
                        raise AssertionError()
            elif s == "_Unwind_Resume":
                if not (kind == 4 and d == PLT):
                    raise AssertionError()
                timer.plt(lib, x, linked)
            else:
                if not (kind == 4 and x == funcs[s][0]):
                    raise AssertionError()
                if s == append:
                    if not (a in {v[1] for v in TABLES.values()} and d == APPEND and off == 24):
                        raise AssertionError()
                else:
                    if not (a == APPEND and "drop_in_place$LT$std..io..error..Error" in s and d == 0x141ab00):
                        raise AssertionError()
            fields.append(dict(offset=off, kind=kind, addend=add, width=4, symbol=s, linked=x, node=d,
                               literal=data.hex() if data else None))
        result = compare(b, t, fields)
        if not (result["relocation_qualified"] and compare(b,y,fields)["relocation_qualified"]):
            raise AssertionError()
        fixed = set(range(n))-{m["offset"]+i for m in fields for i in range(4)}
        def matches(body):
            return len(body) == n and all(body[j]==b[j] for j in fixed) and all(
                c.dest(body,a,m["offset"])==m["node"] for m in fields)
        if not (matches(t) and not matches(t[:-1]) and not matches(t+b"\0")):
            raise AssertionError()
        if not (all(not matches(t[:i]+bytes([q^1])+t[i+1:]) for i,q in enumerate(t))):
            raise AssertionError()
        u = c.unwind(img, o, section, frames[a])
        if a == LEAF:
            src = bytes.fromhex(u["source_hex"])
            dst = bytes.fromhex(u["target_hex"])
            if not (not u["same_fixed"] and len(src) == 64 and len(dst) == 60):
                raise AssertionError()
            if not (src[21:] == dst[21:] + bytes(4)):
                raise AssertionError()
        else:
            if not (u["same_fixed"]):
                raise AssertionError()
        stats = dict(size=n, raw=result["raw_equal_bytes"], linked_raw=sum(x==z for x,z in zip(t,y)),
                     fixed=len(fixed), fields=len(fields), lsda=len(u["lsda_hex"])//2)
        count.update(stats)
        print(hex(a), *stats.values(), u["same_fixed"])
        rows[hex(a)] = dict(symbol=sym, pc=pc, end=a+n, fields=fields, target=t.hex(),
                            source=b.hex(), linked=y.hex(), unwind=u)
    print(len(rows), dict(count))
    return dict(target=c.SHA, cases=rows, tables=TABLES, linked_table=base, header=header.hex(),
                pointer_fields=entries, root=code.hex(), root_pc=start, root_fields=c.raw(obj,root)["fields"])


if __name__ == "__main__":
    report = json.dumps(check(Path(sys.argv[1])),sort_keys=True,indent=2)+"\n"
    path = HERE / "evidence.json"
    if "--write" in sys.argv:
        path.write_text(report)
    if not (path.read_text() == report):
        raise AssertionError()
