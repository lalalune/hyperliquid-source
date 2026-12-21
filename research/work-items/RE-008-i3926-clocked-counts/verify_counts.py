"""Check the complete clocked counter writers at both placements."""
from collections import defaultdict
import importlib.util
from pathlib import Path
import struct
import sys

import branches

HERE = Path(__file__).resolve().parent
BASE = HERE.parent / "RE-008-i3926-mempool-size-record"
sys.path.insert(0, str(BASE))
spec = importlib.util.spec_from_file_location("original_size_proof", BASE / "verify_sizes.py")
prev = importlib.util.module_from_spec(spec)
spec.loader.exec_module(prev)
WRITER, GATHER, TABLES = prev.WRITER, prev.GATHER, prev.TABLES
q, r, p, elf, require, clock = prev.q, prev.r, prev.p, prev.elf, prev.require, prev.clock


def comparison(raw, fields, sites, *, cached=False):
    ref = r.body(WRITER)
    require([tuple(x) for x in sites] == list(q.stream.target().frame(WRITER)["sites"]),
            "all target exception ranges")
    placed = q.place(raw, WRITER, fields)
    counts = p.compare(raw, ref, fields)
    require((len(fields), len(sites)) == (100, 20), "field or exception count")
    if cached:
        require(placed == ref, "full writer placement")
        require((counts["bytes"], counts["relocation_bytes"], counts["raw_equal_bytes"],
                 counts["equal_non_relocation_bytes"]) == (5102, 400, 4716, 4702),
                "matched comparison totals")
        require(not counts["raw_equal"] and counts["relocation_qualified"], "expected relocated match")
        ops = branches.decoded(placed)
        graph, incoming, jumps = branches.edges(ops)
        require(len(ops) == 1202 and len(jumps) == 157, "full instruction and branch counts")
        return counts, dict(instructions=len(ops), branches=jumps,
                            overwrites=branches.entry(ops, graph, incoming, True))
    require((counts["bytes"], counts["relocation_bytes"], counts["raw_equal_bytes"],
             counts["equal_non_relocation_bytes"]) == (5102, 400, 4701, 4687),
            "comparison totals")
    require(not counts["raw_equal"] and not counts["relocation_qualified"], "known mismatch")
    proof = branches.analyze(ref, placed, sites)
    require([i for i, pair in enumerate(zip(placed, ref, strict=True)) if pair[0] != pair[1]]
            == counts["non_relocation_difference_offsets"], "placed delta")
    return counts, proof


# Follow the same complete graph as the original MIT size probe. This
# build also has common instruction and operand offsets for the writer.
def inspect(folder, plan, *, cached=True):
    def roots(funcs, app, path):
        old_writer = q.DIRECT[WRITER]
        try:
            if cached:
                q.DIRECT[WRITER] = "7records9put_sizes"
            return prev.roots(funcs, app, path)
        finally:
            q.DIRECT[WRITER] = old_writer

    def compare(raw, fields, sites):
        return comparison(raw, fields, sites, cached=cached)

    return graph(folder, plan, prev, WRITER, roots, compare)


def graph(folder, plan, packet, focus, roots, compare):
    """Walk each specialized caller through its original relocation schedule."""
    q, r, p, clock, tables_by_address = packet.q, packet.r, packet.p, packet.clock, packet.TABLES
    app = packet.elf.Image((folder / "hl").read_bytes())
    files = [path for path in sorted(folder.glob("hl.*.o"))
             if path.name.startswith(("hl.node.", "hl.base.", "hl.std-", "hl.serde_core-"))]
    funcs, objects = q.object_row(files)
    symbols = {(n, pc) for n, kind, pc in app._symtab(".symtab", ".strtab") if kind == 2}
    for slot in q.IMPORTS:
        p.import_at(q.stream.target(), slot, q.IMPORTS[slot])
    pending = roots(funcs, app, plan)
    formatter, writer = {}, None
    links, checked = {}, {}
    tables = set()
    outside = defaultdict(set)
    while pending:
        a, name, pc, obj, sec = pending.popleft()
        original = (obj, sec)
        require(original in funcs[name] and (name, pc) in symbols, "function definition")
        if (a, pc) in checked:
            require(checked[a, pc] == original, "inconsistent local definition")
            continue
        checked[a, pc] = original
        raw, native = obj.section(sec), r.body(a)
        require(len(native) == q.stream.target().frame(a)["range"], f"extent {a:#x}")
        live = app.body(pc, len(raw))
        linked = bytearray(raw)
        fields, local = [], {}
        for (off, (kind, i, add)), dest in zip(sorted(obj.relocations(sec).items()), q.GOALS[a], strict=True):
            rule, stem = q.role(dest)
            label = obj.symbol(i)
            require((kind, add) == (rule, -4) and raw[off:off+4] == bytes(4), f"operand {a:#x} {off:#x}")
            actual = r.destination(live, pc, off)
            p.bind(local, dest, actual)
            struct.pack_into("<i", linked, off, actual-pc-off-4)
            if dest in q.IMPORTS:
                require(label == stem, "import name")
                p.import_at(app, actual, stem)
            elif dest in q.GOT:
                require(stem in label and r.dyn[dest] == q.GOT[dest][0] and app.slots[actual] == label,
                        f"GOT {dest:#x} {label}")
                if dest == q.HEX and label not in formatter:
                    formatter[label] = q.stream.check_hex(folder, app, label, app.symbols[label])
                if dest in (0x64E13D8, 0x64E13E0):
                    size = 256 if dest == 0x64E13D8 else 16
                    require(p.read(app, ".rodata", app.symbols[label], size) ==
                            r.read(r.dyn[dest], size), "escape data")
            elif packet is not prev and dest == packet.JUMP:
                require(a == packet.PHASE, "phase table owner")
                packet.phases(obj, i, sec, objects, app, actual, pc)
            elif dest in tables_by_address:
                clock.table(obj, i, objects, dest, app, actual, pending, funcs, tables)
            elif dest in q.DIRECT:
                key = p.symbol(label)
                require(stem in label and (key, actual) in symbols, f"symbol {dest:#x} {label}")
                if dest in q.GOALS:
                    owner = obj.syms[i][2]
                    if owner:
                        target = obj, owner
                    else:
                        target, = funcs[key]
                    pending.append((dest, key, actual, *target))
                else:
                    outside[dest].add(app.frame(actual)["range"])

            else:
                q.check_data(obj, i, objects, dest, app, actual)
            fields.append(dict(offset=off, width=4, kind=kind, addend=add, role=stem, destination=dest))
        require(bytes(linked) == live, "local code")
        frame = q.frame(obj, sec, app, pc, a)
        require(q.place(raw, a, fields, (pc, local)) == live, "local placement")
        if a == focus:
            counts, proof = compare(raw, fields, frame["sites"])
            record = dict(start=a, end=a+len(raw), source_offset=0, source_body_sha256=r.sha(raw),
                          target_body_sha256=r.sha(native), relocations=fields, comparison=counts,
                          flow=proof, **frame)
            writer = raw, record
            print("aligned writer", hex(a), len(raw), "fields", len(fields), "sites", len(frame["sites"]),
                  "branches", len(proof["branches"]), "raw equal", counts["raw_equal_bytes"],
                  "fixed differences", counts["non_relocation_difference_offsets"])
            continue
        require(q.place(raw, a, fields) == native, "reference placement")
        counts = p.compare(raw, native, fields)
        require(counts["relocation_qualified"], f"fixed byte {a:#x}")
        print(hex(a), len(raw), counts["raw_equal_bytes"], counts["equal_non_relocation_bytes"],
              len(fields), len(frame["sites"]), r.sha(raw), r.sha(native))
        p.bind(links, a, r.sha(raw))
    require(tables == set(tables_by_address) and len(formatter) == 1, "tables and hex path")
    require(set(links) == set(q.GOALS) - {focus} and writer is not None, "all paths resolved")
    for a, sizes in sorted(outside.items()):
        print("outside", hex(a), sorted(sizes), "target", len(r.body(a)))
    print("linked definitions", len(checked), "distinct helpers", len(links))
    data, record = writer
    doc = dict(sha256=r.SHA, records=[record], helpers={hex(k): v for k, v in sorted(links.items())},
               hex_object_sha256=next(iter(formatter.values())),
               tables={hex(k): list(tables_by_address[k]) for k in sorted(tables)},
               external={hex(a): sorted(sizes) for a, sizes in sorted(outside.items())})
    return data, doc
