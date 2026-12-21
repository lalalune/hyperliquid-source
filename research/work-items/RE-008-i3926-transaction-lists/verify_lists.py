"""Bind the complete borrowed lists and their original call graphs to node #115."""
from collections import defaultdict, deque
import json
import re
import struct
import sys

from list_sources import PACKETS, PROGRAM, load

branches = load("branch_checks", PROGRAM / "branches.py")
KEYS, GROUPS, COMMIT = 0x25F2530, 0x25EE1D0, 0x25F31E0
FOCUS = {"keys": KEYS, "groups": GROUPS, "commit": COMMIT}
VERIFY = {"keys": "verify_events.py", "groups": "verify_groups.py", "commit": "verify_batch.py"}
EXPECTED = {
    KEYS: (1598, 379, 50, 30, 7, 1480, 1478),
    GROUPS: (2353, 538, 71, 40, 9, 2195, 2193),
    COMMIT: (1876, 437, 57, 36, 8, 1737, 1732),
}


def source(case):
    path = PACKETS[case]
    sys.path.insert(0, str(path))
    return load("previous_"+case, path / VERIFY[case])


def key_roots(packet, funcs, app, plan):
    """Resolve all five event callers and their own inline decisions."""
    pending = deque()
    owners = set()
    for label, start in packet.SOURCES.items():
        key = label + "_at"
        name, = [n for n in funcs if f"4diag{len(key)}{key}17h" in n]
        (obj, sec), = funcs[name]
        pc = app.symbols[name]
        body = app.body(pc, obj.sh[sec][5])
        marker = "records9put_items" if start == KEYS else "records3put"
        (off, writer), = [(off, packet.p.symbol(obj.symbol(i))) for off, (rel, i, add) in
                          obj.relocations(sec).items() if rel == 4 and add == -4 and marker in obj.symbol(i)]
        linked = packet.r.destination(body, pc, off)
        packet.require(body[off-1] == 0xE8 and linked == app.symbols[writer], "linked caller")
        (owner, index), = funcs[writer]
        pending.append((start, writer, linked, owner, index))
        owners.add(writer)
        print("caller", key, hex(off-1), hex(start))
    found = []
    for line in plan.read_text().splitlines():
        pattern = r"'[^']+12begin_tagged17h[^']+' inlined into '([^']+7records(?:3put|9put_items)17h[^']+)'"
        pair = re.search(pattern, line)
        packet.require(pair is not None, "label call")
        found.append(pair[1])
    packet.require(len(found) == len(owners) == 5 and owners == set(found), "separate compiled rows")
    return pending


def roots(packet, focus, funcs, app, plan):
    if focus == KEYS:
        return key_roots(packet, funcs, app, plan)
    if focus == COMMIT:
        return packet.roots(funcs, app, plan)
    old = packet.q.DIRECT[focus]
    try:
        packet.q.DIRECT[focus] = "7records9put_items"
        return packet.roots(funcs, app, plan)
    finally:
        packet.q.DIRECT[focus] = old


def comparison(packet, a, raw, fields, sites):
    r, q, p, require = packet.r, packet.q, packet.p, packet.require
    node = r.body(a)
    require([tuple(x) for x in sites] == list(q.stream.target().frame(a)["sites"]), "exception ranges")
    placed = q.place(raw, a, fields)
    require(placed == node, "full writer placement")
    counts = p.compare(raw, node, fields)
    require(counts["relocation_qualified"] and not counts["raw_equal"], "writer comparison")
    ops = branches.decoded(placed)
    graph, incoming, jumps = branches.edges(ops)
    result = (len(raw), len(ops), len(jumps), len(fields), len(sites), counts["raw_equal_bytes"],
              counts["equal_non_relocation_bytes"])
    require(result == EXPECTED[a], "writer totals")
    if a == COMMIT:
        # The tuple has been opened and its serializer stored. The
        # first quote can use the pointer and length from the '[' write.
        expected = {
            0xA1: "mov r12, qword ptr [rsp]",
            0xB9: "mov byte ptr [rax + rsi], 0x5b",
            0xC0: "mov qword ptr [r12 + 0x10], rsi",
            0xC5: "mov byte ptr [rsp + 0x20], 0",
            0xCA: "mov qword ptr [rsp + 0x28], rbp",
            0xCF: "mov rbx, qword ptr [r15 + 0x28]",
            0xD3: "mov r13, qword ptr [r15 + 0x30]",
            0xD7: "cmp qword ptr [r12], rsi",
            0xE6: "mov byte ptr [rax + rsi], 0x22",
            0x128: "mov r12, qword ptr [rsp]",
            0x12C: "mov rsi, qword ptr [r12 + 0x10]",
        }
        require(all(f"{ops[k].mnemonic} {ops[k].op_str}" == v for k, v in expected.items()), "tuple start")
        require(graph[0xD3] == {0xD7} and incoming[0xD7] == {0xD3}, "first label")
        return counts, dict(instructions=len(ops), branches=jumps)
    if a == KEYS:
        store, skip, load, close = 0x164, 0x16B, 0x204, 0x20C
    else:
        store, skip, load, close = 0x167, 0x16E, 0x669, 0x671
        require(incoming[0x1BC] == {0x196, 0x1B8}, "first group join")
        require(graph[0x196] == {0x198, 0x1BC}, "group comma")
        expected = {
            0x190: "mov r12, qword ptr [rsp]",
            0x194: "test al, 1",
            0x1B8: "mov r12, qword ptr [rsp]",
            0x1BC: "mov rsi, qword ptr [r12 + 0x10]",
            0x26D: "mov r14, qword ptr [rbx + 0x10]",
            0x271: "mov r15, qword ptr [rbx + 0x18]",
            0x275: "mov r12, qword ptr [rsp]",
            0x28D: "mov byte ptr [rax + rsi], 0x2c",
        }
        require(all(f"{ops[k].mnemonic} {ops[k].op_str}" == v for k, v in expected.items()), "group body")
    expected = {store: "mov qword ptr [r15 + 0x10], rsi", skip: f"je {close:#x}",
                load: "mov r15, qword ptr [rsp]", load+4: "mov rsi, qword ptr [r15 + 0x10]",
                close: "cmp qword ptr [r15], rsi"}
    require(all(f"{ops[k].mnemonic} {ops[k].op_str}" == v for k, v in expected.items()), "list close")
    require(skip in branches.reach(graph, 0) and skip not in branches.reach(graph, 0, store), "list length")
    require(incoming[close] == {skip, load+4} and skip not in incoming[load], "empty list edge")
    return counts, dict(instructions=len(ops), branches=jumps)


def inspect(packet, case, folder, plan):
    focus = FOCUS[case]
    require = packet.require
    error_map = None
    q, r, p, clock, tables_by_address = packet.q, packet.r, packet.p, packet.clock, packet.TABLES
    app = packet.elf.Image((folder / "hl").read_bytes())
    files = [path for path in sorted(folder.glob("hl.*.o"))
             if path.name.startswith(("hl.node.", "hl.base.", "hl.std-", "hl.serde_core-"))]
    funcs, objects = q.object_row(files)
    symbols = {(n, pc) for n, kind, pc in app._symtab(".symtab", ".strtab") if kind == 2}
    for slot in q.IMPORTS:
        p.import_at(q.stream.target(), slot, q.IMPORTS[slot])
    pending = roots(packet, focus, funcs, app, plan)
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
                    if focus == KEYS and dest == packet.ERROR:
                        (owner, idx), = funcs[key]
                        error_map = packet.error_arms.inspect(q, dest, owner, idx, objects, app, actual)
                        earlier_bytes = (packet.HERE / "unequal.bin").read_bytes()
                        require(owner.section(idx) == earlier_bytes[1636:], "unchanged error encoder")

            else:
                q.check_data(obj, i, objects, dest, app, actual)
            fields.append(dict(offset=off, width=4, kind=kind, addend=add, role=stem, destination=dest))
        require(bytes(linked) == live, "local code")
        frame = q.frame(obj, sec, app, pc, a)
        require(q.place(raw, a, fields, (pc, local)) == live, "local placement")
        if a == focus:
            counts, proof = comparison(packet, a, raw, fields, frame["sites"])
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
    old = json.loads((packet.HERE / "records.json").read_bytes())
    for item in old["records"]:
        require(links[item["start"]] == item["source_body_sha256"], "unchanged supporting body")
    if focus == KEYS:
        require(error_map is not None and len(outside[packet.ERROR]) == 1, "separate error mapping")
        # Compare through JSON so that Python tuples and saved arrays are consistent.
        require(json.loads(json.dumps(error_map)) == old["error_map"], "error mapping changed")
        doc["producers"] = packet.events.callers(r, require)
    elif focus == COMMIT:
        doc["paths"] = packet.commit_paths.callers(r, require)
    else:
        doc["paths"] = packet.block_paths.callers(r, require)
    return data, doc


def earlier(packet, case, folder, plan):
    blob, raw, doc = packet.inspect(folder, plan)
    base = packet.HERE
    packet.require((base / "bodies.bin").read_bytes() == blob, "earlier helper objects")
    name = {"keys": "unequal.bin", "groups": "writer.bin", "commit": "long_tuple.bin"}[case]
    packet.require((base / name).read_bytes() == raw, "earlier writer object")
    previous = json.loads((base / "records.json").read_bytes())
    packet.require(json.loads(json.dumps(doc)) == previous, "earlier comparison")
    print("earlier", name, len(raw), packet.r.sha(raw))
