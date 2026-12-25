"""Check the calls, symbols and data for the account report under two placements."""
from collections import defaultdict, deque
import struct

from origins import (
    ASSET, CLOCK, DESCRIPTOR, FIELDS, LABELS, POSITION, SEQ, STATE, TAG, WRITER,
    elf, p, q, r, require, tag_layout,
)

# Separate inventories for the two *different* outer functions. The local
# one folds two opening braces into shared blocks and inlines the first
# closing bracket. Its reserve sites follow the resulting block ordering.
LOCAL_WRITER = (FIELDS[WRITER][:13] + FIELDS[WRITER][15:25] + [r.RES]*29
                + [q.R2, r.RES, r.RES, 0x64DF498, r.FREE, r.RESUME])
OPEN = {WRITER}
EXACT = set(FIELDS) - OPEN


def descriptor(obj, symbol, objects, app, pc):
    source, section, base = q.resolve(obj, symbol, objects)
    record = source.section(section)[base:base+40]
    linked = p.read(app, ".data.rel.ro", pc, 40)
    edges = {off-base: item for off, item in source.relocations(section).items()
             if base <= off < base+40}
    require(sorted(edges) == [0, 16], "two string pointers")
    values, local = [], []
    for off, expected in zip((0, 16), LABELS, strict=True):
        kind, index, add = edges[off]
        require(kind == 1, "absolute object pointer")
        src, part, start = q.resolve(source, index, objects)
        position = start+add
        require(position >= 0 and position+len(expected) <= len(src.section(part)), "label bounds")
        values.append(src.section(part)[position:position+len(expected)])
        slot = app.slots[pc+off]
        address = app.symbols[slot] if slot in app.symbols else int(slot, 16)
        local.append(p.read(app, ".rodata", address, len(expected)))
    tag_layout(record, values)
    tag_layout(linked, local)


def identity(dest, *, ordered=False):
    if ordered and dest == WRITER:
        return 4, "records11put_account"
    if dest == DESCRIPTOR:
        return 2, "FAssetPosition variant descriptor"
    if dest == r.DIGITS:
        return 2, "digit pairs"
    return q.role(dest)


def place(raw, start, fields, local=None, *, ordered=False):
    """Exact comparison only. No shared offsets for the unequal writer."""
    require(start in FIELDS and len(raw) == len(r.body(start)), "complete function")
    require([f["offset"] for f in fields] == q.offsets(start), "decoded reference sites")
    data = bytearray(raw)
    for field, expected in zip(fields, FIELDS[start], strict=True):
        pos = field["offset"]
        require(identity(expected, ordered=ordered) == (field["kind"], field["role"]), "role or relocation kind")
        require((field["width"], field["destination"], field["addend"]) == (4, expected, -4),
                "relocation shape")
        require(raw[pos:pos+4] == bytes(4), "nonzero compiler placeholder")
        pc, target = (start, expected) if local is None else (local[0], local[1][expected])
        struct.pack_into("<i", data, pos, target-pc-pos-4)
    return bytes(data)


def open_placement(raw, fields, live, pc, endpoints):
    data = bytearray(raw)
    last = 0
    for field in fields:
        pos = field["offset"]
        require(last <= pos <= len(data)-4 and data[pos:pos+4] == bytes(4),
                "local operand bounds")
        struct.pack_into("<i", data, pos, endpoints[field["destination"]]-pc-pos-4)
        last = pos+4
    require(data == live, "local link placement")


def program(folder):
    app = elf.Image((folder / "hl").read_bytes())
    paths = [path for path in sorted(folder.glob("hl.*.o"))
             if path.name.startswith(("hl.node.", "hl.base.", "hl.std-", "hl.amount.", "hl.itoa-"))]
    funcs, objects = q.object_row(paths)
    return app, funcs, objects


def named(funcs, fragment):
    key, = [s for s in funcs if fragment in s]
    (obj, sec), = funcs[key]
    return key, obj, sec


def roots(app, funcs, *, ordered=False):
    names = {}
    for stem, opcode, offset in (("4diag6report17h", 0xE8, 0x13D), ("4diag9report_at17h", 0xE9, 1)):
        key, obj, sec = named(funcs, stem)
        pc, raw = app.symbols[key], obj.section(sec)
        kind, index, addend = obj.relocations(sec)[offset]
        name = p.symbol(obj.symbol(index))
        require((kind, addend, raw[offset-1]) == (4, -4, opcode) and identity(WRITER, ordered=ordered)[1] in name,
                "clock or direct caller")
        linked = app.body(pc, len(raw))
        require(linked[offset-1] == opcode and r.destination(linked, pc, offset) == app.symbols[name],
                "actual call target")
        p.bind(names, WRITER, name)
        if opcode == 0xE8:
            names[CLOCK] = key
    return names


def schedule(placed, reference):
    """Check that the only change is the position of the 136-byte step."""
    left, right = r.decode(placed), r.decode(reference)
    require(len(left) == len(right) == 789, "outer instructions")

    def operations(items):
        return [(op.mnemonic, op.op_str, bytes(op.bytes)) for op in items]

    have, want = operations(left), operations(right)
    require(want[526][:2] == ("add", "r15, 0x88") and have[530] == want[526], "loop stride")
    require(have[:526] == want[:526] and have[531:] == want[531:], "unaffected instruction ranges")
    require(have[526:530] == want[527:531], "closing brace store")
    require([op.address for op in right[526:532]] ==
            [0x8C8, 0x8CF, 0x8D4, 0x8D8, 0x8DB, 0x8E0], "target ordering")
    require([op.address for op in left[526:532]] ==
            [0x8C8, 0x8CD, 0x8D1, 0x8D4, 0x8D9, 0x8E0], "control ordering")
    diff = [i for i, (x, y) in enumerate(zip(placed, reference, strict=True)) if x != y]
    require(diff == list(range(0x8C9, 0x8E0)), "all control differences")
    return diff


def inspect(folder, *, ordered=False, control=False):
    require(ordered or not control, "schedule control requires the ordered build")
    app, funcs, objects = program(folder)
    definitions = {(n, pc) for n, kind, pc in app._symtab(".symtab", ".strtab") if kind == 2}
    names = roots(app, funcs, ordered=ordered)
    clock = names[CLOCK]
    (root, part), = funcs[clock]
    work = deque([(CLOCK, clock, app.symbols[clock], root, part)])
    owners = {}
    seen, outside, exact, gaps = set(), defaultdict(set), {}, {}
    selected = None
    while work:
        a, key, pc, obj, sec = work.popleft()
        p.bind(owners, a, (key, pc, obj, sec))
        if a in seen:
            continue
        seen.add(a)
        require((obj, sec) in funcs[key], "whole function section")
        raw, target = obj.section(sec), r.body(a)
        require((key, pc) in definitions, f"definition for {a:#x}")
        live = app.body(pc, len(raw))
        destinations = LOCAL_WRITER if a == WRITER and not ordered else FIELDS[a]
        fields, endpoints = [], {}
        for (off, (kind, index, add)), goal in zip(sorted(obj.relocations(sec).items()),
                                                  destinations, strict=True):
            rule, stem = identity(goal, ordered=ordered)
            require((kind, add) == (rule, -4) and raw[off:off+4] == bytes(4), f"operand {a:#x}")
            label = obj.symbol(index)
            addr = r.destination(live, pc, off)
            p.bind(endpoints, goal, addr)
            if goal == DESCRIPTOR:
                descriptor(obj, index, objects, app, addr)
            elif goal in q.IMPORTS:
                require(label == stem, "import name")
                p.import_at(app, addr, stem)
            elif goal in q.GOT:
                require(stem in label and r.dyn[goal] == q.GOT[goal][0] and app.slots[addr] == label,
                        f"GOT {goal:#x} {label}")
                if goal in (0x64E13D8, 0x64E13E0):
                    n = 256 if goal == 0x64E13D8 else 16
                    require(p.read(app, ".rodata", app.symbols[label], n) == r.read(r.dyn[goal], n),
                            "escape table contents")
            elif goal in q.DIRECT:
                n = p.symbol(label)
                require(stem in n and (n, addr) in definitions, f"function {goal:#x} {n}")
                if goal in FIELDS:
                    p.bind(names, goal, n)
                    # Resolve the symbol in the calling unit before looking
                    # for an external definition. Two itoa copies share a name.
                    section = obj.syms[index][2]
                    if section:
                        owner = obj, section
                    else:
                        owner, = funcs[n]
                    work.append((goal, n, addr, *owner))
                else:
                    outside[goal].add(app.frame(addr)["range"])
            else:
                q.check_data(obj, index, objects, goal, app, addr)
            fields.append(dict(offset=off, width=4, kind=kind, addend=add, role=stem, destination=goal))

        if a in OPEN and not ordered:
            first, second = obj.frame(sec, 0), app.frame(pc)
            require(len(raw) == first["range"] == second["range"], "open object size")
            delta = elf.differences(first, second)
            require(not delta or (delta == ["cfa"] and elf.trimmed(first["cfa"]) ==
                                  elf.trimmed(second["cfa"])), "open link frame")
            open_placement(raw, fields, live, pc, endpoints)
            print("open", hex(a), len(raw), len(target), len(fields), r.sha(raw), r.sha(target))
            gaps[a] = raw, fields, second
            continue

        frame = q.frame(obj, sec, app, pc, a)
        require(place(raw, a, fields, (pc, endpoints), ordered=ordered) == live, "linked placement")
        positioned = place(raw, a, fields, ordered=ordered)
        stats = p.compare(raw, target, fields)
        if control and a == WRITER:
            delta = schedule(positioned, target)
            require(not stats["relocation_qualified"] and stats["non_relocation_difference_offsets"] == delta,
                    "unqualified comparison")
            print("control step", hex(a), len(raw), "fixed differences", len(delta), r.sha(raw))
        else:
            require(positioned == target and stats["relocation_qualified"], f"target placement {a:#x}")
            exact[a] = r.sha(raw)
        print("compared" if ordered else "verified", hex(a), len(raw), stats["raw_equal_bytes"],
              stats["equal_non_relocation_bytes"], len(fields), len(frame["sites"]),
              r.sha(raw), r.sha(target))
        if a == WRITER:
            require(len(raw) == 3500 and len(fields) == 61 and len(frame["sites"]) == 9, "report totals")
            require((stats["raw_equal_bytes"], stats["equal_non_relocation_bytes"]) ==
                    ((3268, 3233) if control else (3291, 3256)), "fixed and raw totals")
        if a == (WRITER if ordered else TAG):
            selected = raw, dict(start=a, end=a+len(raw), source_offset=0, source_body_sha256=r.sha(raw),
                                 target_body_sha256=r.sha(target), comparison=stats, relocations=fields, **frame)

    require(seen == set(FIELDS) and selected is not None, "all called functions reached")
    expected = set(FIELDS) if ordered and not control else EXACT
    require(set(exact) == expected and set(gaps) == (set() if ordered else OPEN), "comparison scope")
    for addr in sorted(outside):
        print("outside", hex(addr), sorted(outside[addr]), len(r.body(addr)))
    print("full comparisons", len(exact), sum(len(r.body(a)) for a in exact))
    if ordered:
        return selected, exact, {hex(k): sorted(v) for k, v in sorted(outside.items())}
    return selected, gaps, exact


def late_tag(folder):
    """Locate the same field call in the deferred-read control."""
    app, funcs, objects = program(folder)
    name, obj, sec = named(funcs, "diag..FAssetPosition")
    (off, index), = [(off, i) for off, (kind, i, add) in obj.relocations(sec).items()
                     if "15serialize_entry" in obj.symbol(i) and (kind, add) == (4, -4) and off < 0x60]
    require(off == 0x50 and obj.section(sec)[off-1:off+4] == b"\xe8"+bytes(4),
            "tag control call")
    label = p.symbol(obj.symbol(index))
    (owner, field), = funcs[label]
    raw = owner.section(field)
    pc = app.symbols[name]
    require(r.destination(app.body(pc, len(obj.section(sec))), pc, off) == app.symbols[label],
            "tag control placement")
    require(len(raw) == 532 and len(r.body(TAG)) == 547, "deferred tag read changed")
    print("deferred tag control", len(raw), len(r.body(TAG)), r.sha(raw))
