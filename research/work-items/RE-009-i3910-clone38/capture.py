"""Extract only compiler sections, symbols, RELAs and unwind. No node input."""
from hashlib import sha256
from pathlib import Path
import json

import unwind_compare_115 as u

M = Path("research/work-items")
HERE = Path(__file__).resolve().parent


def sha(b):
    return sha256(b).hexdigest()


def check(ok, msg):
    u.require(bool(ok), msg)


def encode(data):
    return (json.dumps(data, indent=2, sort_keys=True)+"\n").encode()


def raw(fn):
    return bytes.fromhex(fn["raw"])


def frame(row):
    return {k: v.hex() if isinstance(v, bytes) else list(v) if isinstance(v, tuple) else v
            for k, v in row.items() if k in u.FIELDS}


def files(directory, pattern):
    result = []
    for path in sorted(directory.glob(pattern)):
        obj = u.Object(path.read_bytes())
        identity = {"file": path.name, "sha256": sha(obj.data)}
        for names, idx, at, size in obj.functions():
            result.append((obj, identity, names, idx, at, size))
    check(result, "emitted units "+pattern)
    return result


def select(units, name, size=None):
    [(o, identity, names, section, offset, length)] = [
        fn for fn in units if (size is None or fn[5] == size) and any(name in s for s in fn[2])]
    body = o.section(section)
    check(offset == 0 and len(body) == length, "complete STT_FUNC")
    fields = []
    for k, (kind, ref, addend) in sorted(o.relocations(section).items()):
        check(kind in (2, 4, 9) and addend == -4 and body[k:k+4] == bytes(4),
              "signed compiler field")
        fields.append([k, kind, addend, o.symbol(ref)])
    rec = o.frame(section, 0)
    check(rec and rec["range"] == length, "associated FDE")
    return dict(unit=identity, section=section, symbols=names, raw=body.hex(), fields=fields,
                unwind=frame(rec))


def field(fn, index):
    [name] = [s for k, kind, add, s in fn["fields"] if k == index]
    return name


def source_bytes(src):
    check(src["encoding"] == "binary", "binary source")
    i, n = src["offset"], src["length"]
    code = Path(src["path"]).read_bytes()[i:i+n]
    check(len(code) == n and sha(code) == src["body_sha256"], "support source")
    return code


def sources():
    # Read only independent ET_REL scanner exports and the seven linked slot anchors.
    source = M/"RE-009-i3910-home-placement/probes.json"
    exports = json.loads(source.read_bytes())
    callers = {}
    for key in ("inline", "scan"):
        item = exports[key]
        body = bytes.fromhex(item["body"])
        offsets = [f[0] for f in item["fields"]]
        check(all(body[k:k+4] == bytes(4) for k in offsets), "unlinked caller")
        clone = item["symbols"]["clone"]
        check(sha(bytes.fromhex(clone["code"])) == clone["sha256"], "scanner clone dependency")
        callers[key] = dict(symbol=item["symbol"], size=len(body), sha256=sha(body),
                            fields=item["fields"], clone_size=clone["size"], clone_sha256=clone["sha256"])
    support = json.loads((HERE/"support.json").read_bytes())
    for anchor in support.values():
        source_bytes(anchor["source"])
    return dict(callers=callers, source=str(source), sha256=sha(source.read_bytes()), support=support)


def compiler_data(units, fn, off):
    symbol = field(fn, off)
    objects = {key["file"]: (obj, key) for obj, key, *_ in units}
    o, identity = objects[fn["unit"]["file"]]
    kind, i, add = o.relocations(fn["section"])[off]
    check(kind == 2 and add == -4, "PC32")
    _, _, section, start, _ = o.syms[i]
    if not section:
        # Follow the whole LLVM-suffixed symbol across CGUs.
        [(o, identity, section, start)] = [
            (other, unit, s, at) for other, unit in objects.values()
            for name, typ, s, at, size in other.syms if s and typ == 1 and other.text(name) == symbol]
    buf = o.section(section)
    check(not start, "whole data section")
    output = dict(symbol=symbol, raw=buf.hex(), section=section, unit=identity)
    rel = o.relocations(section)
    if rel:
        typ, target, delta = rel[0]
        check(typ == 1 and not delta and len(rel) == 1 and len(buf) == 24 and
              buf[:8] == bytes(8), "compiler Location")
        _, _, path_section, at, _ = o.syms[target]
        length = int.from_bytes(buf[8:16], "little")
        path = o.section(path_section)[at:at+length+1]
        check(len(path) == length+1 and path[-1] == 0 and path.startswith(b"/rustc/"),
              "complete rustc path")
        output.update(filename=path[:-1].decode(), path_section=path_section,
                      path_offset=at, pointer=[0, typ, delta])
    return output


def extract(directory):
    units = files(directory, "clone_maps.clone_maps.*.rcgu.o")

    def method(n, *tags):
        [name] = [name for row in units if row[-1] == n for name in row[2]
                  if all(tag in name for tag in tags)]
        return select(units, name, n)

    wrapper = method(69, "8BTreeSet", "6String", "5clone5Clone5clone")
    clone = select(units, field(wrapper, 27), 1205)
    check("6String" in clone["symbols"][0] and "SetValZST" in clone["symbols"][0], "String set")
    drop = select(units, field(clone, 1148), 196)
    dying = select(units, field(drop, 98), 938)
    functions = dict(wrapper=wrapper, clone=clone, drop=drop, dying=dying,
                     other=method(1205, "clone_subtree", "3Vech"),
                     integer=method(773, "clone_subtreey"),
                     drop_wrapper=method(196, "3mem4drop", "8BTreeSet", "6String"))
    data = {str(k): compiler_data(units, clone, k) for k, kind, _, _ in clone["fields"] if kind == 2}
    data["outer"] = compiler_data(units, wrapper, 59)
    # The parsed exception specification ends before three zero tail bytes.
    # Recover the whole compiler section via the FDE's single LSDA relocation.
    [obj] = [o for o, key, ns, idx, at, n in units
             if key == clone["unit"] and idx == clone["section"]]
    section, start, *_ = obj._sites[clone["section"], 0]
    table, at = obj.place(obj.relocations(section)[start+17])
    exception = obj.section(table)
    check(at == 0 and not obj.relocations(table) and
          exception == bytes.fromhex(clone["unwind"]["lsda"]) + bytes(3), "whole LSDA")
    return dict(functions=functions, data=data, sources=sources(),
                exception=dict(section=table, raw=exception.hex()))
