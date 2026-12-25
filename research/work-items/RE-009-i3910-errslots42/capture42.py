"""Follow RocksDB Error construction and both dyn Error receivers in genuine Rust ET_REL."""
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, "research/work-items/RE-009-i3910-wave540")
from inputs import check, encode, sha, u


def one(values):
    v, = values
    return v


def capture(path, driver=None, io=False):
    pattern = "driver.driver.*.o" if driver or io else "probe*.probe*.rcgu.o"
    objects = {p.name: u.Object(p.read_bytes()) for p in sorted(path.glob(pattern))}
    funcs = {(n, sec): (names, size) for n, o in objects.items()
             for names, sec, at, size in o.functions() if not at}
    check(objects, "post-ThinLTO probe CGUs")

    def follow(key, offset, expected, token=""):
        name, sec = key
        o = objects[name]
        kind, sym, add = o.relocations(sec)[offset]
        ident = o.symbol(sym)
        target, base = o.syms[sym][2:4]
        check(kind == expected and add == (0 if expected == 1 else -4)
              and not base and token in ident, "typed relocation " + token)
        if target:
            return name, target
        return one(k for k, (names, size) in funcs.items() if ident in names)

    def model(key):
        name, sec = key
        obj = objects[name]
        names, size = funcs[key]
        code, ranges = obj.body(sec, 0, size)
        fields = [dict(offset=at, kind=kind, addend=add, symbol=obj.symbol(sym))
                  for at, (kind, sym, add) in sorted(obj.relocations(sec).items())]
        check(code == obj.section(sec) and list(ranges) == [(f["offset"], 4) for f in fields]
              and all(code[i:i+w] == bytes(w) for i, w in ranges), "whole ET_REL section")
        frame = {k: v.hex() if isinstance(v, bytes) else v for k, v in obj.frame(sec, 0).items() if k != "start"}
        return dict(unit=name, section=sec, names=names, size=size, fields=fields,
                    body=code.hex(), sha256=sha(code), frame=frame)

    def constant(key, at):
        obj = objects[key[0]]
        kind, sym, add = obj.relocations(key[1])[at]
        sec, base = obj.syms[sym][2:4]
        check(kind == 2 and add == -4 and sec and obj.section_name(sec).startswith(".rodata"), "literal section")
        return obj.section(sec)[base:base+16]

    def getter(key):
        f = model(key)
        raw = constant(key, one(f["fields"])["offset"])
        check(len(raw) == 16, "128-bit TypeId")
        return dict(f, literal=raw.hex())

    def receiver(method, offset, token):
        key = follow(method, offset, 2)
        name, sec = key
        raw = objects[name].section(sec)
        check(len(raw) == 88, "dyn Error vtable")
        name_of_debug = objects[name].symbol(objects[name].relocations(sec)[24][1])
        check(token in name_of_debug, "typed Debug receiver")
        debug = follow(key, 24, 1, token) if not io else None
        typ = getter(follow(key, 56, 1, "type_id"))
        return key, debug, dict(unit=name, section=sec, layout=struct.unpack("<QQ", raw[8:24]),
                                debug=name_of_debug, type_id=typ)

    if io:
        hold = one(k for k, (names, _) in funcs.items() if "hold_constructors" in names)
        convert = follow(hold, 3, 2, "3new17")
        ctor = follow(convert, 63, 4, "construct")
        table = follow(ctor, 8, 2)
        obj = objects[table[0]]
        check(obj.section(table[1]) == bytes(48) and sorted(obj.relocations(table[1])) == list(range(0, 48, 8)),
              "I/O ErrorVTable")
        keys = [follow(table, i*8, 1, token) for i, token in enumerate(
            ("object_drop", "object_ref", "object_boxed", "object_downcast", "object_drop_front", "no_backtrace"))]
        inner, _, incoming = receiver(keys[1], 7, "3std2io5error")
        outer, _, outgoing = receiver(keys[2], 6, "ErrorImpl")
        cleanup = follow(ctor, 128, 4, "ErrorImpl")
        check(cleanup == follow(outer, 0, 1, "std..io..error"), "I/O boxed drop")
        lazy = follow(keys[0], 18, 4, "LazyLock")
        check(lazy == follow(keys[4], 18, 4, "LazyLock") == follow(cleanup, 18, 4, "LazyLock"), "I/O LazyLock")
        keep = one(k for k, (names, _) in funcs.items() if "keep_payload" in names)
        payload = follow(keep, 3, 2, "std..io..error")
        other = follow(inner, 0, 1, "std..io..error")
        check(payload != other and payload[0] != other[0], "two physical originals")
        check(payload == follow(keys[0], 27, 4) == follow(keys[0], 62, 4), "normal and unwind I/O calls")
        check(other == follow(cleanup, 37, 4) == follow(cleanup, 52, 4) == follow(convert, 82, 4),
              "two cleanup calls and conversion")
        check(other == follow(follow(inner, 40, 1), 0, 1), "Display drop")
        methods = [getter(key) if k == 3 else model(key) for k, key in enumerate(keys)]
        return dict(objects={name: sha(o.data) for name, o in objects.items()}, methods=methods,
                    inner=incoming, outer=outgoing, construct=model(ctor), convert=model(convert),
                    payload=model(payload), exceptional=model(other), helper=model(lazy), cleanup=model(cleanup),
                    keep=model(keep), hold=model(hold))

    if driver:
        check({name: sha(o.data) for name, o in objects.items()} == driver["objects"],
              "same objects as errors41")
        drop = driver["types"]["string"]["methods"][0]
        key = (drop["unit"], drop["section"])
        check(model(key)["body"] == drop["body"], "post-LTO driver section")
        at = drop["fields"][0]["offset"]
        result = dict(helper=model(follow(key, at, 4)))
        for f in drop["fields"]:
            if f["kind"] != 2:
                continue
            sym = f["symbol"]
            name, sec = one((n, row[2]) for n, o in objects.items() for k, row in enumerate(o.syms)
                            if row[2] and not row[3] and o.symbol(k) == sym)
            obj = objects[name]
            raw = obj.section(sec)
            if obj.relocations(sec):
                check(len(raw) == 24 and list(obj.relocations(sec)) == [0], "panic location")
                n, j = follow((name, sec), 0, 1)
                text = objects[n].section(j)
                check(text.endswith(b"\0") and len(text)-1 == int.from_bytes(raw[8:16], "little"), "panic location file")
                result["location"] = dict(symbol=sym, file=text.decode(), body=raw.hex())
            else:
                result["message"] = dict(symbol=sym, literal=raw.decode())
        return result

    ctor = one(key for key, (names, _) in funcs.items() if "anyhow" in names[0] and "9construct17h" in names[0])
    convert = one(key for key, (names, _) in funcs.items() if "From" in names[0] and "anyhow" in names[0])
    check(follow(convert, 57, 4, "construct") == ctor, "RocksDB Error conversion")
    table = follow(ctor, 8, 2)
    obj = objects[table[0]]
    check(obj.section(table[1]) == bytes(48) and sorted(obj.relocations(table[1])) == list(range(0, 48, 8)),
          "six method ErrorVTable")
    keys = [follow(table, i*8, 1, token) for i, token in enumerate(
        ("object_drop", "object_ref", "object_boxed", "object_downcast", "object_drop_front", "no_backtrace"))]
    ik, dbg, inner = receiver(keys[1], 7, "rocksdb..Error")
    ok, _, outer = receiver(keys[2], 6, "ErrorImpl")
    cleanup = follow(ctor, 149, 4, "ErrorImpl")
    check(cleanup == follow(ok, 0, 1, "rocksdb..Error"), "outer drop via constructor and boxed receiver")
    lazy = follow(keys[0], 18, 4, "LazyLock")
    check(lazy == follow(keys[4], 18, 4, "LazyLock") == follow(cleanup, 18, 4, "LazyLock"), "LazyLock symbol")
    methods = [getter(key) if k == 3 else model(key) for k, key in enumerate(keys)]
    typed = dict(table=table[1], construct=model(ctor), methods=methods, inner=inner, outer=outer,
                 cleanup=model(cleanup), convert=model(convert), lazy=model(lazy),
                 inner_drop=model(follow(ik, 0, 1, "rocksdb..Error")),
                 description=model(follow(ik, 64, 1, "description")), debug=model(dbg),
                 literals=[constant(dbg, at).decode() for at in (23, 52)])
    return dict(objects={name: sha(o.data) for name, o in objects.items()}, types={"rocks": typed})


if __name__ == "__main__":
    data = capture(Path(sys.argv[1]))
    fresh = Path(sys.argv[2])
    driver = json.loads((fresh/"compiler.json").read_bytes())
    data["driver"] = {k: capture(fresh/k/"main", driver[k]) for k in ("main", "short")}
    body = encode(data)
    Path(sys.argv[3]).write_bytes(body)
    print(len(data["objects"]), "RocksDB probe CGUs + two errors41 helpers", sha(body))
