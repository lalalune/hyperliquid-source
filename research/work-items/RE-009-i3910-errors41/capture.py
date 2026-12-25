"""Recover constructor-to-table-to-first-method relations from typed Rust ET_RELs."""
from pathlib import Path
from hashlib import sha256
import json
import struct
import sys

sys.path.insert(0, "tools")
from unwind_compare_115 import Object, require


def digest(data):
    return sha256(data).hexdigest()


def one(seq):
    result, = seq
    return result


def capture(root):
    units = {p.name: Object(p.read_bytes()) for p in sorted(root.glob("driver.driver.*.o"))}
    functions = {(u, i): (names, n) for u, obj in units.items()
                 for names, i, at, n in obj.functions() if at == 0}

    def destination(u, section, offset, token, kind):
        obj = units[u]
        ty, sym, add = obj.relocations(section)[offset]
        name = obj.symbol(sym)
        dest, pos = obj.syms[sym][2:4]
        require(ty in kind and add == (0 if ty == 1 else -4) and not pos and token in name,
                f"relocation role {token}")
        if dest:
            return u, dest
        return one(key for key, (names, _) in functions.items() if name in names)

    def model(key):
        u, i = key
        names, n = functions[key]
        obj = units[u]
        raw, offsets = obj.body(i, 0, n)
        require(n == len(obj.section(i)) and all(w == 4 and raw[o:o+w] == bytes(w) for o, w in offsets),
                "ET_REL fields")
        fields = []
        for off, (ty, sym, add) in sorted(obj.relocations(i).items()):
            fields.append(dict(offset=off, kind=ty, symbol=obj.symbol(sym), addend=add))
        require([x["offset"] for x in fields] == [o for o, w in offsets], "complete relocations")
        frame = obj.frame(i, 0)
        return dict(unit=u, section=i, names=names, size=n, body=raw.hex(), sha256=digest(raw),
                    fields=fields, frame={k: b.hex() if isinstance(b, bytes) else b for k, b in frame.items()
                                         if k != "start"})

    def identity(key):
        u, i = key
        m = model(key)
        obj = units[u]
        f = one(m["fields"])
        kind, sym, add = obj.relocations(i)[f["offset"]]
        sec, base = obj.syms[sym][2:4]
        require(kind == 2 and add == -4 and sec and obj.section_name(sec).startswith(".rodata"), "TypeId")
        m["literal"] = obj.section(sec)[base:base+16].hex()
        require(len(m["literal"]) == 32, "128-bit identity")
        return m

    def dyn_error(key):
        u, i = key
        obj = units[u]
        raw = obj.section(i)
        rel = obj.relocations(i)
        debug = obj.symbol(rel[24][1])
        require(len(raw) == 88 and all(t == 1 and not add for t, sym, add in rel.values()), "trait layout")
        return dict(unit=u, section=i, debug=debug, layout=struct.unpack("<QQ", raw[8:24]),
                    type_id=identity(destination(u, i, 56, "type_id", (1,))))

    types = {}
    for (u, i), (names, _) in functions.items():
        if "9construct17h" not in names[0] or "anyhow" not in names[0]:
            continue
        obj = units[u]
        table_u, s = destination(u, i, min(obj.relocations(i)), "", (2,))
        require(table_u == u and obj.section(s) == bytes(48) and sorted(obj.relocations(s)) == list(range(0, 48, 8)),
                "constructor binds local six-method table")
        keys = [destination(u, s, 8*k, token, (1,)) for k, token in enumerate(
            ("object_drop", "object_ref", "object_boxed", "object_downcast", "object_drop_front", "no_backtrace"))]
        borrow, boxed = keys[1:3]
        inner = dyn_error(destination(*borrow, 7, "", (2,)))
        outer = dyn_error(destination(*boxed, 6, "", (2,)))
        label = one(key for key, token in {"quote": "QuoteError", "io": "3std2io5error",
                    "string": "MessageError", "integer": "TryFromIntError", "format": "5ErrorNtB5_5Debug"}.items()
                    if token in inner["debug"])
        require("ErrorImpl" in outer["debug"] and label not in types, "unique typed table")
        methods = [identity(key) if k == 3 else model(key) for k, key in enumerate(keys)]
        unwind = next(x for x in model((u, i))["fields"] if "LazyLock" in x["symbol"] or "ErrorImpl" in x["symbol"])
        cleanup = model(destination(u, i, unwind["offset"], "", (4,)))
        typed = dict(table=s, construct=model((u, i)), methods=methods, inner=inner, outer=outer, cleanup=cleanup)
        if label == "io":
            operands = [x for x in methods[0]["fields"] if "42drop_in_place$LT$std..io..error" in x["symbol"]]
            typed["payload"] = [model(destination(*keys[0], x["offset"], "", (4,))) for x in operands]
            typed["exceptional_payload"] = [model(destination(u, cleanup["section"], x["offset"], "", (4,)))
                                            for x in cleanup["fields"] if "42drop_in_place$LT$std..io..error" in x["symbol"]]
        types[label] = typed
    require(set(types) == {"quote", "io", "string", "integer", "format"}, "all five types")
    keep = model(one(key for key, (names, n) in functions.items() if "hold_constructors" in names))
    held = []
    for f in keep["fields"][5:]:
        require("drop_in_place" in f["symbol"], "held drop")
        held.append(model(destination(keep["unit"], keep["section"], f["offset"], "", (2, 4, 9))))
    return dict(objects={u: digest(obj.data) for u, obj in units.items()}, types=types, keep=keep, held=held)


if __name__ == "__main__":
    output = Path(sys.argv[1])
    data = {arg.split("=", 1)[0]: capture(Path(arg.split("=", 1)[1])) for arg in sys.argv[2:]}
    blob = (json.dumps(data, sort_keys=True, separators=(",", ":")) + "\n").encode()
    output.write_bytes(blob)
    for label, run in data.items():
        print(label, "objects", len(run["objects"]), "drops", {name: row["methods"][0]["size"]
                                                             for name, row in run["types"].items()})
    print(output.name, digest(blob))

