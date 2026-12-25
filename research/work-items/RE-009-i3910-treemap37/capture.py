"""Extract only compiler sections, symbols, RELAs and unwind. No node input."""
from hashlib import sha256
from pathlib import Path
import json

import unwind_compare_115 as u

M = Path("research/work-items")
OPTIONS = M / "RE-009-i3910-options-link"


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


def native(root):
    records = json.loads((root/OPTIONS/"peers.json").read_text())
    result = {}
    for key in ("_rjem_malloc", "_rjem_sdallocx"):
        src = records[key]["source"]
        i, n = src["offset"], src["length"]
        blob = (root/src["path"]).read_bytes()[i:i+n]
        check(src["encoding"] == "binary" and records[key]["relocations"] is None and
              sha(blob) == src["body_sha256"], "unmasked allocator source")
        result[key] = src
    return result


def family(units, key, set_value):
    # Distinguish the two methods from the Set API wrapper and the two entry methods.
    matching = [fn for fn in units if len(fn[2]) == 1 and key in fn[2][0]
                and ("SetValZST" in fn[2][0]) == set_value]
    def method(*tags):
        [symbol] = [s for fn in matching for s in fn[2] if all(t in s for t in tags) and "9remove_kv0" not in s]
        return select(matching, symbol)
    result = {name: method("8BTreeMap", "6"+name) for name in ("insert", "remove")}
    result.update(vacant=method("11VacantEntry", "12insert_entry"),
                  occupied=method("13OccupiedEntry", "9remove_kv"))
    return result


def data_symbols(units, names):
    objects = {id(row[0]): (row[0], row[1]) for row in units}
    result = {}
    for obj, unit in objects.values():
        for name, kind, idx, off, size in obj.syms:
            if not idx or kind != 1 or obj.text(name) not in names:
                continue
            sym = obj.text(name)
            check(sym not in result and not off, "unique literal")
            buf = obj.section(idx)
            check(size == len(buf), "whole literal")
            evidence = dict(raw=buf.hex(), section=idx, unit=unit)
            rel = obj.relocations(idx)
            if rel:
                typ, target, delta = rel[0]
                check(typ == 1 and not delta and len(rel) == 1 and size == 24 and
                      buf[:8] == bytes(8), "compiler Location")
                _, _, d, offset, _ = obj.syms[target]
                length = int.from_bytes(buf[8:16], "little")
                payload = obj.section(d)[offset:offset+length+1]
                check(len(payload) == length+1 and payload[-1] == 0 and payload.startswith(b"/rustc/"),
                      "complete rustc path")
                evidence.update(filename=payload[:-1].decode(), path_section=d,
                                path_offset=offset, pointer=[0, typ, delta])
            result[sym] = evidence
    check(set(result) == names, "all compiler data resolved")
    return result


def extract(positive, negative, root):
    obj = files(positive, "sets.sets.*.rcgu.o")
    neg = files(negative, "sets.sets.*.rcgu.o")
    subjects = family(obj, "6String", True)
    controls = {key+"_"+label: family(obj, tag, is_set)
                for key, tag in (("string", "6String"), ("vector", "3Vech"), ("path", "7PathBuf"))
                for label, is_set in (("set", True), ("unit", False)) if key != "string" or not is_set}
    controls["mallocx"] = family(neg, "6String", True)
    wrappers = {}
    for name, size in (("insert", 10), ("remove", 5)):
        [symbol] = [s for row in obj for s in row[2]
                    if "8BTreeSet" in s and "6String" in s and "6"+name in s]
        wrappers[name] = select(obj, symbol, size)
    for role, peer, field_offset in (("recurse", "vacant", 88), ("tracking", "occupied", 35)):
        subjects[role] = select(obj, field(subjects[peer], field_offset))
    keys = {s for role in ("vacant", "occupied") for _, kind, _, s in subjects[role]["fields"]
            if kind == 2}
    return dict(functions=subjects, controls=controls, wrappers=wrappers, data=data_symbols(obj, keys),
                native=native(root))
