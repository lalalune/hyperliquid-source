"""Capture only compiler inputs, serialized ET_REL sections and their unwind records."""
import hashlib
import json
from pathlib import Path

import unwind_compare_115 as u

HERE = Path(__file__).resolve().parent
PROBE = "research/work-items/RE-009-i3910-dirs36"
JEM = "research/work-items/RE-002-i3929-sysroot-btree-fromiter-census/harness/jem_abi.rs"


def sha(blob):
    return hashlib.sha256(blob).hexdigest()


def check(test, msg):
    u.require(bool(test), msg)


def encode(record):
    return (json.dumps(record, indent=2, sort_keys=True) + "\n").encode()


def frame(record):
    return {k: v.hex() if isinstance(v, bytes) else list(v) if isinstance(v, tuple) else v
            for k, v in record.items() if k in u.FIELDS}


def inputs(root):
    return {PROBE+"/main.rs": sha((HERE/"main.rs").read_bytes()),
            PROBE+"/short.rs": sha((HERE/"short.rs").read_bytes()),
            JEM: sha((root/JEM).read_bytes())}


# Compiler field offsets identify symbols in the selected object.
BASE = {"create": ("std", "10DirBuilder7__create", 3615),
        "nul": ("alloc", "8NulErrorNtNt", 57),
        "display": ("dirs", "10string_ref", 23)}
EDGES = {
    "create": {166: "next_back", 359: "component_eq", 531: "as_path",
               1207: "copy", 1427: "descriptor", 1508: "mkdir", 1539: "errno",
               1593: "switch", 1621: "decode_kind", 1671: "drop_error", 1734: "callback",
               1739: "allocating", 2231: "metadata", 2371: "handle_error", 2385: "malloc",
               2523: "reserve", 2801: "sdallocx", 3569: "panic", 3611: "resume"},
    "nul": {19: "usize", 37: "literal", 47: "write"},
    "display": {19: "pad"}}
IMPORTS = {"copy": "memcpy", "mkdir": "mkdir", "errno": "__errno_location",
           "resume": "_Unwind_Resume", "malloc": "_rjem_je_malloc", "sdallocx": "_rjem_je_sdallocx"}
USERS = {
    "static_panic": ("std", "PanicPayload8take_box", 65),
    "begin_panic": ("std", "PanicPayload8take_box", 83),
    "to_vec": ("std", "ConvertVec6to_vec", 114),
    "elf_object": ("std", "gimli3elf6Object", 28),
    "library": ("std", "gimli7Library", 67),
    "alloc_error": ("std", "default_alloc_error_hook", 357),
    "slow_path": ("std", "check_public_boundary9slow_path", 274),
    "backtrace": ("std", "10__print_fmts_", 608),
    "column": ("std", "print_raw_with_column", 1013)}


def units(directory):
    objects, ids = {}, {}
    for unit in ("dirs", "std", "core", "alloc"):
        pattern = "dirs.dirs.*-cgu.0.rcgu.o" if unit == "dirs" else f"dirs.{unit}-*.rcgu.o.rcgu.o"
        [p] = sorted(directory.glob(pattern))
        obj = u.Object(p.read_bytes())
        ids[unit] = dict(name=p.name, sha256=sha(obj.data))
        objects[unit] = obj
    return objects, ids


def capture(objects):
    sections = {}
    for unit, obj in objects.items():
        for names, idx, offset, size in obj.functions():
            for sym in names:
                sections.setdefault(sym, []).append((unit, idx, offset, size))

    def get(sym):
        [(unit, idx, offset, size)] = sections[sym]
        obj = objects[unit]
        raw = obj.section(idx)
        check(offset == 0 and len(raw) == size, "whole ET_REL section")
        fields = []
        for k, (kind, ref, add) in sorted(obj.relocations(idx).items()):
            check(kind in (2, 4, 9) and raw[k:k+4] == bytes(4), "compiler field")
            fields.append([k, kind, add, obj.symbol(ref)])
        unwind = obj.frame(idx, 0)
        check(unwind is not None and unwind["range"] == size, "ET_REL frame")
        return dict(symbol=sym, unit=unit, section=idx, raw=raw.hex(),
                    fields=fields, unwind=frame(unwind))

    functions = {}
    for role, (unit, token, size) in {**BASE, **USERS}.items():
        [name] = [s for s, locations in sections.items() if token in s and
                  any(k == unit and n == size for k, i, off, n in locations)]
        functions[role] = get(name)
    symbols = {}
    for key, offsets in EDGES.items():
        root = functions[key]
        fields = {k: sym for k, _, _, sym in root["fields"]}
        for off, role in offsets.items():
            sym = fields[off]
            symbols[role] = sym
            if role in IMPORTS:
                check(sym == IMPORTS[role], "import")
            elif role not in ("descriptor", "switch", "literal"):
                functions[role] = get(sym)
        check(set(fields.values()) == {symbols[k] for k in offsets.values()}, "complete symbol list")
    check(len(set(symbols.values())) == len(symbols), "distinct symbols")
    constants = {}
    for key, off, role in (("create", 1427, "descriptor"), ("create", 1593, "switch"),
                           ("nul", 37, "literal")):
        root = functions[key]
        obj = objects[root["unit"]]
        _, ref, _ = obj.relocations(root["section"])[off]
        _, _, sh, offset, length = obj.syms[ref]
        block, name = obj.section(sh), obj.section_name(sh)
        rel = obj.relocations(sh)
        if role == "switch":
            check(name.startswith(".rodata.") and block == bytes(48), "switch")
            cells = []
            for at, (kind, target, add) in sorted(rel.items()):
                _, _, sec, val, _ = obj.syms[target]
                check(kind == 2 and sec == root["section"] and at == len(cells)*4, "PC32 cell")
                cells.append([at, kind, val+add])
            check(len(cells) == 12, "three four-way switches")
            constants[role] = dict(section=sh, cells=cells)
        elif role == "descriptor":
            [(at, (kind, ref2, add))] = rel.items()
            check(name.startswith(".data.rel.ro") and len(block) == 24 and
                  (at, kind, add) == (0, 1, 0) and block[:8] == bytes(8), "descriptor pointer")
            _, _, dest, val, n = obj.syms[ref2]
            literal = obj.section(dest)
            check(val == 0 and len(literal) == int.from_bytes(block[8:16], "little")
                  and not obj.relocations(dest), "descriptor length")
            constants[role] = dict(section=sh, raw=block.hex(), literal=literal.hex(),
                                   string_section=dest)
        else:
            check(name.startswith(".rodata") and length and not rel, "literal")
            constants[role] = dict(section=sh, offset=offset, raw=block[offset:offset+length].hex())
    return dict(symbols=symbols, functions=functions, constants=constants)


def extract(positive, negative, root):
    obj, obj_ids = units(positive)
    result = capture(obj)
    control, ctl_ids = units(negative)
    other = capture(control)
    for key in BASE:
        a, b = result["functions"][key], other["functions"][key]
        check(a["raw"] == b["raw"] and a["unwind"] == b["unwind"] and
              [r[:3] for r in a["fields"]] == [r[:3] for r in b["fields"]], "stable roots")
    neg = other["functions"]["metadata"]
    check(result["functions"]["metadata"]["symbol"] == neg["symbol"], "same metadata symbol")
    result.update(positive=obj_ids, negative=ctl_ids, control=neg, sources=inputs(root),
                  short_roots={key: other["functions"][key] for key in BASE})
    return result
