"""Extract only Rust ET_REL facts, with no node or old registry inputs."""
from hashlib import sha256
from pathlib import Path
import json
import struct
import sys

sys.path.insert(0, "tools")
from unwind_compare_115 import Object, require


def digest(raw):
    return sha256(raw).hexdigest()


def section(obj, i):
    ns, sec, at, size = next(r for r in obj.functions() if r[1] == i)
    require(not at and size == len(obj.section(i)), "section extent")
    fr = obj.frame(i, at)
    j, p, q, _, _ = obj._sites[i, at]
    require(fr["range"] == size and fr["lsda"] is fr["personality"] is None, "frame")
    body, fields = obj.body(i, 0, size)
    (off, width), = fields
    kind, idx, addend = obj.relocations(i)[off]
    require(kind in (2, 9) and width == 4 and addend == -4 and body[off:off+4] == bytes(4), "relocation")
    return dict(section=sec, size=size, body=body.hex(), sha256=digest(body), symbol=ns[0],
                cie=fr["cie"].hex(), cfa=fr["cfa"].hex(), fde=obj.section(j)[p:q].hex(),
                field=dict(offset=off, kind=kind, addend=addend, symbol=obj.symbol(idx)))


def child(obj, sec, off, expected, token):
    kind, i, add = obj.relocations(sec)[off]
    _, _, s, x, _ = obj.syms[i]
    require((kind, add, x) == (expected, 0 if expected == 1 else -4, 0) and s > 0
            and token in obj.symbol(i), "local object relation")
    return s


def literal(obj, model, count):
    field = model["field"]
    kind, i, add = obj.relocations(model["section"])[field["offset"]]
    _, _, s, x, _ = obj.syms[i]
    require(kind == 2 and add == -4 and s and obj.section_name(s).startswith(".rodata"), "literal")
    data = obj.section(s)[x:x+count]
    require(len(data) == count, "short constant")
    model.update(literal=data.hex(), literal_section=s, literal_offset=x)


def trait(obj, sec):
    raw = obj.section(sec)
    require(len(raw) == 88, "dyn Error")
    display = child(obj, sec, 40, 1, "")
    require(len(obj.section(display)) == 32, "dyn Display")
    slots = {}
    for field, (kind, idx, add) in obj.relocations(sec).items():
        require(kind == 1 and not add, "absolute slot")
        slots[str(field)] = obj.symbol(idx)
    type_id = section(obj, child(obj, sec, 56, 1, "7type_id"))
    literal(obj, type_id, 16)
    desc = section(obj, child(obj, sec, 64, 1, "11description"))
    literal(obj, desc, 40)
    result = dict(table=sec, display=display, raw=raw.hex(), slots=slots, layout=list(struct.unpack(
                  "<QQ", raw[8:24])), type_id=type_id, description=desc)
    if "5ErrorNtB5_5Debug" in slots["24"]:
        debug = section(obj, child(obj, sec, 24, 1, "5Debug"))
        literal(obj, debug, 5)
        result["debug"] = debug
    return result


def groups(obj):
    result = {}
    for s in range(len(obj.sh)):
        if not obj.section_name(s).startswith(".data.rel.ro") or len(obj.section(s)) != 48:
            continue
        rels = obj.relocations(s)
        if 8 not in rels or "object_ref" not in obj.symbol(rels[8][1]):
            continue
        require(sorted(rels) == list(range(0, 48, 8)), "ErrorVTable")
        borrowed = section(obj, child(obj, s, 8, 1, "object_ref"))
        boxed = section(obj, child(obj, s, 16, 1, "object_boxed"))
        cast = section(obj, child(obj, s, 24, 1, "object_downcast"))
        literal(obj, cast, 16)
        inner = trait(obj, child(obj, borrowed["section"], 7, 2, ""))
        outer = trait(obj, child(obj, boxed["section"], 6, 2, ""))
        require("ErrorImpl" in outer["slots"]["24"], "boxed type")
        tag, = [label for label, token in (("quote", "QuoteError"), ("integer", "TryFromIntError"),
                                          ("format", "5ErrorNtB5_5Debug"), ("message", "MessageError"))
                if token in inner["slots"]["24"]]
        require(tag not in result, "duplicate role")
        result[tag] = dict(table=s, callbacks=[obj.symbol(rels[i][1]) for i in sorted(rels)],
                           borrow=borrowed, boxed=boxed, cast=cast, inner=inner, outer=outer)
    return result


def profile(folder):
    methods, output, sysfiles = {}, {}, []
    for path in sorted(folder.glob("*.o")):
        if not path.name.startswith("driver.driver."):
            sysfiles.append(path)
            continue
        obj = Object(path.read_bytes())
        group = groups(obj)
        if group:
            require(not output, "separated groups")
            output = dict(groups=group, unit=path.name, object_sha256=digest(obj.data))
        for names, i, off, size in obj.functions():
            if size == 9 and "Display" in names[0]:
                m = section(obj, i)
                require("3std2io5error" in m["field"]["symbol"], "IO Display")
                methods["io"] = m
            elif size == 20 and "6String" in names[0] and "Display" in names[0]:
                m = section(obj, i)
                require("9Formatter3pad" in m["field"]["symbol"], "String Display")
                methods["string"] = m
            else:
                continue
            m.update(unit=path.name, object_sha256=digest(obj.data))
    require(set(output["groups"]) == {"quote", "integer", "format", "message"}
            and set(methods) == {"io", "string"}, "incomplete driver")
    for p in sysfiles:
        obj = Object(p.read_bytes())
        for names, i, off, size in obj.functions():
            for m in methods.values():
                if m["field"]["symbol"] not in names:
                    continue
                b, fields = obj.body(i, off, size)
                require(all(w == 4 and not any(b[x:x+w]) for x, w in fields), "helper relocations")
                require("callee" not in m, "multiple definitions")
                m.update(callee=dict(unit=p.name, object_sha256=digest(obj.data), section=i, size=size,
                                     fields=[x for x, _ in fields], sha256=digest(b), body=b.hex()))
    output.update(methods=methods)
    return output


def summarise(row):
    return dict(unit=row["unit"], object_sha256=row["object_sha256"],
                ids={name: [q["cast"]["literal"], q["inner"]["type_id"]["literal"], q["outer"]["type_id"]["literal"]]
                     for name, q in row["groups"].items()}, methods=row["methods"])


def main():
    root, out = map(Path, sys.argv[1:])
    rows = {}
    for name in ("main", "system", "split", "quote", "anyway"):
        row = profile(root/name)
        info = summarise(row)
        print(name, "io", info["methods"]["io"]["callee"]["size"],
              "String", info["methods"]["string"]["callee"]["size"],
              "io CFA", len(bytes.fromhex(info["methods"]["io"]["cfa"])))
        for label, values in sorted(info["ids"].items()):
            print(name, label, *values)
        rows[name] = row if name == "main" else info
    out.write_text(json.dumps(rows, sort_keys=True, indent=2)+"\n")
    print("detached", digest(out.read_bytes()))


if __name__ == "__main__":
    main()
