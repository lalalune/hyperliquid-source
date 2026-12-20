"""Place complete line writers. Compare unequal flag rows by instruction boundary."""
import struct

from producers import CASES, ERRORS, FLAGS, base, q, r, p, elf, require, producers

IP, FLOAT, WORD = 0x26A71C0, 0x2774670, 0x25FBA40
ESC, FREE, DROP, RES = 0x25BF330, r.FREE, 0x25F9BF0, 0x231E050
ROWS = [x[1] for x in CASES.values()]
BOOL = [0x459FD8, 0x5F144D, r.COPY]
NUM = [WORD, r.COPY]
q.GOT[0x64E13D0] = (0x5D0E4C0, "20write_to_zmij_buffer")
q.DIRECT.update({FLOAT: "diag..Number", WORD: q.DIRECT[q.DEC], **{a: "records3put" for a in ROWS}})
q.LITERALS.update({0x459FD8: b"true", 0x5F144D: b"false"})
q.LOCATIONS[0x6433598] = (b"src/lib.rs", 224, 1)


def clock(name, row):
    return [0x64E0990, 0x64E0F80, FREE, 0x64E0020, 0x2DF6940, row, 0x64E0F88,
            0x14C3950, 0x1533E80, q.E2] + ([FREE, FREE] if name in ERRORS or name == "reject"
                                            else []) + [r.RESUME]


def line(name):
    value = []
    tail = []
    if name in ("quorum", "reject"):
        tail = NUM
    elif name == "greeting":
        tail = BOOL
    else:
        value = (BOOL if name in FLAGS else []) + [FLOAT]
        if name in ERRORS:
            tail = [ESC]
    reserves = dict(quorum=9, reject=9, state=10, kvs=8, greeting=9, state_error=13, kvs_error=11)
    return ([0x64DF480, 0x2506050, ESC, IP] + value + [FREE, FREE, DROP, FREE] + tail +
            [q.LINE] + [RES]*reserves[name] + [q.R2, 0x64DF498, FREE, r.RESUME])


q.GOALS = {
    **{a: clock(name, row) for name, (a, row, *_) in CASES.items()},
    **{row: line(name) for name, (_, row, *_) in CASES.items()},
    FLOAT: [0x64E13D0, r.COPY, RES, RES],
    WORD: [0x5F1383]*3 + [0x6433598, 0x64DF848, 0x6433598, 0x64DF520],
    **{a: q.GOALS[a] for a in (IP, 0x25BD380, 0x25BE0D0, ESC, q.LINE, RES, q.R2,
                                0x231DC90, q.GROW2, DROP, q.E2, 0x2DF6940, 0x2DD9980)},
}
FLAG_POS = {CASES[name][1]: (0x1DD if name == "greeting" else 0x180) for name in FLAGS}


def roots(funcs, app):
    names = {}
    for tag, (clocked, row, site, *_) in CASES.items():
        for suffix in ("", "_at"):
            key = tag + suffix
            n, = [s for s in funcs if f"4diag{len(key)}{key}17h" in s]
            (obj, sec), = funcs[n]
            pc = app.symbols[n]
            code = app.body(pc, obj.sh[sec][5])
            (off, callee), = [(off, p.symbol(obj.symbol(i))) for off, (kind, i, add)
                              in obj.relocations(sec).items() if kind == 4 and add == -4 and
                              "records3put" in obj.symbol(i)]
            require(code[off-1] == 0xE8 and r.destination(code, pc, off) == app.symbols[callee],
                    f"caller {key}")
            if not suffix:
                require(off == site+1, "clock site")
                names[clocked] = n
            p.bind(names, row, callee)
            print("caller", key, hex(off-1), "row", hex(row))
    return names


def intermediate(a, source, fields, sites):
    """An unequal extent cannot enter the placement registry."""
    code = r.body(a)
    left, right = r.decode(source), r.decode(code)
    require(len(source)+1 == len(code) and len(left) == len(right), "different extent control")
    positions = {z.address: i for i, z in enumerate(left)}
    positions[len(source)] = len(left)
    targets = {z.address: i for i, z in enumerate(right)}
    targets[len(code)] = len(right)
    slots = {}
    for field, dest in zip(fields, q.GOALS[a], strict=True):
        off = field["offset"]
        require(off not in slots and source[off:off+4] == bytes(4), "compiler placeholder")
        require(field["width"] == 4 and field["addend"] == -4 and field["destination"] == dest and
                (field["kind"], field["role"]) == q.role(dest), "flag field identity")
        slots[off] = field
    pairs = {}
    threshold, tests = FLAG_POS[a], 0
    for x, y in zip(left, right, strict=True):
        if y.address == threshold:
            tests += 1
            reg = "bpl" if threshold == 0x1DD else "r13b"
            require((x.mnemonic, x.op_str) == ("test", reg+", "+reg) and
                    (y.mnemonic, y.op_str) == ("test", reg+", 1"), "flag predicate")
            continue
        require(x.size == y.size and x.mnemonic == y.mnemonic, "instruction kind")
        off = x.address+x.size-4
        if off in slots:
            require(x.bytes[:-4] == y.bytes[:-4], "external transfer opcode")
            pairs[off] = y.address+y.size-4
        elif x.mnemonic.startswith("j") and x.op_str.startswith("0x"):
            width = 1 if x.size == 2 else 4
            require(x.bytes[:-width] == y.bytes[:-width] and
                    positions[int(x.op_str, 16)] == targets[int(y.op_str, 16)], "branch")
        else:
            require(x.bytes == y.bytes, f"instruction {a:#x}+{y.address:#x}")
    require(tests == 1 and list(pairs) == list(slots) and list(pairs.values()) == q.offsets(a),
            "field correspondence")
    require(all((v != 0) == bool(v & 1) for v in (0, 1)) and (2 != 0) != bool(2 & 1),
            "valid flag domain")

    def ranges(raw, index):
        return [(index[at], index[at+n], index[pad] if pad else None, action)
                for at, n, pad, action in raw]
    target = q.stream.target().frame(a)
    require(ranges(sites, positions) == ranges(target["sites"], targets), "exception boundaries")
    print("unequal", hex(a), len(source), len(code), "test at", hex(threshold),
          "instructions", len(left), "fields", len(fields), "ranges", len(sites), r.sha(source), r.sha(code))
    return dict(start=a, end=a+len(code), source_length=len(source), flag_test=threshold,
                source_sha256=r.sha(source), target_sha256=r.sha(code),
                unplaced=source.hex(), fields=[dict(f, native_offset=pairs[f["offset"]]) for f in fields],
                instructions=len(left), compiler_sites=sites, reference_sites=target["sites"])


def inspect(folder):
    paths = [p0 for p0 in sorted(folder.glob("hl.*.o"))
             if p0.name.startswith(("hl.node.", "hl.base.", "hl.std-"))]
    funcs, objects = q.object_row(paths)
    app = elf.Image((folder / "hl").read_bytes())
    for slot in (r.COPY, r.RESUME, q.CLOSE):
        p.import_at(q.stream.target(), slot, q.IMPORTS[slot])
    names = roots(funcs, app)
    profile = (folder.parent / "profile.log").read_text().splitlines()
    for tag, (_, row, *_) in CASES.items():
        owned = [s for s in profile if " inlined into '" + names[row] + "'" in s]
        require(sum("12begin_tagged17h" in s.split(" inlined into ")[0] for s in owned) == 1,
                "shared label formatter")
        require(sum("18format_escaped_str17h" in s.split(" inlined into ")[0] for s in owned)
                == int(tag in ERRORS), "owned message")
    functions = {(n, value) for n, kind, value in app._symtab(".symtab", ".strtab") if kind == 2}
    buf, records, negatives = bytearray(), [], []
    bindings, definitions, tables = {}, {}, {}
    for a, goals in q.GOALS.items():
        name = names[a]
        if a in definitions:
            obj, sec = definitions[a]
            require((obj, sec) in funcs[name], "definition identity")
        else:
            (obj, sec), = funcs[name]
        raw, native = obj.section(sec), r.body(a)
        require(len(native) == q.stream.target().frame(a)["range"], "target FDE")
        pc = bindings[a] if a in bindings else app.symbols[name]
        require((name, pc) in functions, "linked function")
        live = app.body(pc, len(raw))
        linked = bytearray(raw)
        local_fields = {}
        visible = []
        for (off, (kind, i, add)), dest in zip(sorted(obj.relocations(sec).items()), goals, strict=True):
            typ, want = q.role(dest)
            label = obj.symbol(i)
            require((kind, add) == (typ, -4) and raw[off:off+4] == bytes(4),
                    f"compiler operand {a:#x}+{off:#x}")
            actual = r.destination(live, pc, off)
            # In the node, itoa and the IPv4 formatter share a 200-byte
            # literal. The local link may keep one copy per producer.
            if dest == base.LOWER[base.LUT]:
                require(dest in q.LITERALS and q.LITERALS[dest] == p.DATA[r.DIGITS], "digit table")
                p.bind(tables, WORD if a == WORD else IP, actual)
            else:
                p.bind(bindings, dest, actual)
            p.bind(local_fields, dest, actual)
            struct.pack_into("<i", linked, off, actual-pc-off-4)
            if dest in q.IMPORTS:
                require(label == want, f"import {label}")
                p.import_at(app, actual, want)
            elif dest in q.GOT:
                require(want in label and r.dyn[dest] == q.GOT[dest][0] and app.slots[actual] == label,
                        f"GOT {dest:#x} {label}")
                if dest in (0x64E13D8, 0x64E13E0):
                    n = 256 if dest == 0x64E13D8 else 16
                    require(p.read(app, ".rodata", app.symbols[label], n) == r.read(r.dyn[dest], n),
                            "escape data")
            elif dest in q.DIRECT:
                require(want in label, f"callee {dest:#x} {label}")
                key = p.symbol(label)
                require((key, actual) in functions, f"local symbol {key}")
                p.bind(names, dest, key)
                owner = obj.syms[i][2]
                if owner and dest in q.GOALS:
                    p.bind(definitions, dest, (obj, owner))
            else:
                q.check_data(obj, i, objects, dest, app, actual)
            visible.append(dict(offset=off, width=4, kind=kind, addend=add, role=want, destination=dest))
        require(bytes(linked) == live, "local placement")
        if a in FLAG_POS:
            obj_frame = obj.frame(sec, 0)
            local = app.frame(pc)
            diff = elf.differences(obj_frame, local)
            require(not diff or (diff == ["cfa"] and
                    elf.trimmed(obj_frame["cfa"]) == elf.trimmed(local["cfa"])), "flag link frame")
            negatives.append(intermediate(a, raw, visible, local["sites"]))
            continue
        require(q.place(raw, a, visible, (pc, local_fields)) == live, "live field sites")
        require(q.place(raw, a, visible) == native, "target placement")
        metadata = q.frame(obj, sec, app, pc, a)
        counts = p.compare(raw, native, visible)
        require(counts["relocation_qualified"], "fixed difference")
        print(hex(a), len(raw), "raw", counts["raw_equal_bytes"],
              "fixed", counts["equal_non_relocation_bytes"], "fields", len(visible),
              "sites", len(metadata["sites"]), r.sha(raw), r.sha(native))
        records.append(dict(start=a, end=a+len(raw), source_offset=len(buf),
                            source_body_sha256=r.sha(raw), target_body_sha256=r.sha(native),
                            relocations=visible, comparison=counts, **metadata))
        buf.extend(raw)
    require(len(set(bindings.values())) == len(bindings), "collapsed destinations")
    require(set(tables) == {WORD, IP} and not set(tables.values()).intersection(bindings.values()),
            "literal identity")
    print("local digit tables", len(set(tables.values())), "target 1")
    print(len(records), "functions", len(buf), "bytes",
          sum(len(t["relocations"]) for t in records), "fields",
          sum(len(t["sites"]) for t in records), "exception ranges")
    return bytes(buf), dict(sha256=r.SHA, records=records, unequal=negatives, producers=producers())
