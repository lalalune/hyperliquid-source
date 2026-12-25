"""Place the four Rust functions using only disjoint compiler matches and outside witnesses."""
from bisect import bisect_right
import re
import struct
from sealed import ARC, CONCAT, RECEIPTS, SYSTEMS, require, only, witness


def links(o):
    return [dict(offset=i, width=4, kind=k, addend=v) for i, _, k, v in o["fields"]]


def mono(items):
    return only(set(items))


def location_list(t, path, line, col):
    sec = only(q for q in t.sections if q["name"] == ".data.rel.ro")
    start = sec["address"]
    end = start+sec["size"]
    data = t.data[sec["offset"]:sec["offset"]+sec["size"]]
    needle = struct.pack("<QII", len(path), line, col)
    return sorted(a for a, d in t.relative.items() if start <= a <= end-24 and
                  data[a-start+8:a-start+24] == needle and t.read(d, len(path)) == path.encode())


def outside(t, model):
    pools = {}
    for name, obj in model.items():
        raw = bytes.fromhex(obj["body"])
        require(all(raw[i:i+4] == bytes(4) and v == -4 and k in (2, 4, 9)
                    for i, _, k, v in obj["fields"]), "object field")
        if name != "arc":
            pools[name] = t.matches(name, raw, links(obj))
    return pools


def bind(table, name, dest):
    require(table.setdefault(name, dest) == dest, "split reference " + name)


def row_edges(t, model, pools, targets):
    edges = {}
    for role in ("row", "pair"):
        for a in pools[role]:
            ops = t.external(a)
            group = {}
            for k in ("receipts", "receipt", "systems", "system"):
                group[k] = mono(ops[i][1] for i, sym, _, _ in model[role]["fields"]
                                if sym.removeprefix(".text.") == model[k]["symbol"])
            for i, sym, _, _ in model[role]["fields"]:
                if sym in ("_rjem_sdallocx", "_Unwind_Resume") or "panic_in_cleanup" in sym:
                    bind(targets, sym, ops[i][1])
            edges[a] = group
    parent = only(a for a, e in edges.items() if e["receipts"] == RECEIPTS or e["systems"] == SYSTEMS)
    require(edges[parent]["receipts"] == RECEIPTS and edges[parent]["systems"] == SYSTEMS and
            len(edges) == 3, "row linkage")
    for vector, item in (("receipts", "receipt"), ("systems", "system")):
        dest = mono(group[item] for group in edges.values())
        require(dest in pools[item], "matching element body")
        bind(targets, model[item]["symbol"], dest)
        for a, group in edges.items():
            if a != parent:
                helper = group[vector]
                require(helper in pools[vector], "other vector template")
                ops = t.external(helper)
                for i, sym, _, _ in model[vector]["fields"]:
                    require(targets[sym] == ops[i][1], "outside vector linkage")
        # Account for templates with other item destinations as competing placements.
        peers = {}
        for helper in pools[vector]:
            ops = t.external(helper)
            peers[helper] = mono(ops[i][1] for i, sym, _, _ in model[vector]["fields"]
                                 if sym == model[item]["symbol"])
        require(len(set(peers.values())) > 1, "missing competitors")
        pools[vector+"_items"] = sorted(set(peers.values()) | set(pools[item]))
        t.proof[vector]["other_items"] = peers
    system = only(pools["system"])
    receipt = targets[model["receipt"]["symbol"]]
    require(all(t.external(system)[i][1] == receipt for i, sym, _, _ in model["system"]["fields"]
                if sym == model["receipt"]["symbol"]), "nested SystemTx receipt")
    t.proof["rows"] = dict(selected=parent, groups=edges)


def neighbors(t, entry, n):
    starts = sorted(a for a in t.fdes if a < entry)[-n:]
    for left, right in zip(starts, starts[1:]+[entry]):
        require((t.fdes[left]["end"]+15) & ~15 == right, "nonadjacent code")
    return starts


def weak_control(t, locations):
    # A deliberately weaker heuristic, never a source of placement decisions.
    text = t.section(CONCAT)
    base = text["address"]
    b = t.data[text["offset"]:text["offset"]+text["size"]]
    starts = sorted(t.fdes)
    uses = {}
    for match in re.finditer(rb"[\x48\x4c]\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]", b):
        pc = base+match.start()
        d = pc+7+struct.unpack_from("<i", b, match.end())[0]
        if d not in locations:
            continue
        owner = starts[bisect_right(starts, pc)-1]
        require(pc+7 <= t.fdes[owner]["end"], "outside LEA")
        ins, value = t.external(owner)[pc+3-owner]
        require(ins.mnemonic == "lea" and value == d, "LEA reference")
        bind(uses, str(owner), d)
    ordered = sorted((int(k), d) for k, d in uses.items())
    wrong, correct = [], 0
    for (lo, l), (a, actual), (hi, r) in zip(ordered, ordered[1:], ordered[2:]):
        if l == r and l != actual:
            wrong.append([lo, a, hi, l, actual])
        correct += l == r == actual
    require(wrong, "no bracketing counterexamples")
    t.proof["weak_control"] = dict(owners=len(ordered), correct=correct, wrong=wrong,
                                   abstain=len(ordered)-correct-len(wrong))


def concat(t, model, pools, targets):
    # The other complete concat specialization has the same code and operand layout.
    obj = model["concat"]
    peer = only(pools["concat"])
    operands = t.external(peer)
    for off, sym, kind, _ in obj["fields"]:
        if kind == 9 or sym == "_Unwind_Resume":
            bind(targets, sym, operands[off][1])
    require(operands[287][1] == targets["memcpy"], "memcpy import")
    # The direct reserve specialization may differ even with identical concat text.
    reserve_name = "7reserve21do_reserve_and_handle"
    reserve_sym = only(sym for off, sym, _, _ in obj["fields"] if reserve_name in sym)
    require(reserve_name in model["reserve"]["symbol"], "reserve symbol")
    def reserves(role, owner, count):
        op = t.external(owner)
        calls = [op[i][1] for i, s, k, _ in model[role]["fields"]
                 if k == 4 and isinstance(s, str) and reserve_name in s]
        require(len(calls) == count, "reserve call count")
        return mono(calls)
    writer = only(a for a in pools["writer"] if a == ((CONCAT+len(bytes.fromhex(obj["body"]))+15)&~15))
    reserve = reserves("writer", writer, 3)
    require(reserve in pools["reserve"] and operands[247][1] in pools["reserve"] and
            reserve != operands[247][1] and
            sum(v == operands[77][1] for ins, v in t.external(reserve).values()) == 2,
            "reserve shares handle_error")
    bind(targets, reserve_sym, reserve)
    name, = [s for _, s, k, _ in obj["fields"] if k == 2]
    data = obj["info"]
    zero, length, line, column = struct.unpack("<QQII", bytes.fromhex(data["location"]))
    require(zero == 0 and length == len(data["path"]) and data["file_ref"]["kind"] == 1, "Location")
    candidates = location_list(t, data["path"], line, column)
    pools["accum"] = candidates
    # The two functions immediately preceding CONCAT both identify the Rayon site.
    drivers = neighbors(t, CONCAT, 2)
    def ray_site(a):
        return only(d for _, d in t.external(a).values()
                    if d in t.relative and t.section(d)["name"] == ".data.rel.ro")
    anchor = mono(ray_site(a) for a in drivers)
    require(pools["collect0"] == pools["collect1"] and len(pools["collect0"]) == 2, "collector copies")
    selected = []
    for j, a in enumerate(pools["collect0"]):
        require(reserves(f"collect{j}", a, 2) == reserve, "collector and writer reserve disagree")
        rec = model[f"collect{j}"]
        op = t.external(a)
        (first, accum), (second, text), (third, rayon) = [
            (i, s) for i, s, k, _ in rec["fields"] if k == 2]
        require(accum == ["location", data["path"], line, column] and text[0] == "text" and
                rayon[0] == "location" and rayon[1].endswith("/src/vec.rs"), "collector source")
        size, rline, col = struct.unpack("<QII", t.read(anchor+8, 16))
        require([rline, col] == rayon[2:] and
                t.read(t.relative[anchor], size).endswith(b"/rayon/src/vec.rs"), "Rayon suffix")
        msg = bytes.fromhex(text[1])
        require(op[third][1] == anchor and t.read(op[second][1], len(msg)) == msg and
                all(op[second][1] in {d for _, d in t.external(p).values()} for p in drivers),
                "shared assertion text and location")
        selected.append(op[first][1])
        require(op[first+6][1] == operands[354][1], "panic_const_add_overflow adjacency")
    chosen = mono(selected)
    require(chosen in candidates and chosen+24 == anchor and operands[348][1] != chosen,
            "same-group adjacent locations")
    bind(targets, name, chosen)
    t.proof["concat_selection"] = dict(peer=peer, reserve=reserve, writer=writer, drivers=drivers,
                                       dissenting_reserve=operands[247][1],
                                       rayon=anchor, collector_locations=selected, candidates=candidates,
                                       dissenting_peer=operands[348][1], chosen=chosen)
    weak_control(t, set(candidates))


def bytecode(t, model, pools, targets):
    # The last whole function before the hidden Arc is a compiler-identified
    # JumpTable formatter. Its table and literal span give independent anchors.
    fmt = only(pools["jump"])
    require([fmt] == neighbors(t, ARC, 1), "adjacent JumpTable")
    outside = t.external(fmt)
    jump = model["jump"]
    start = cursor = outside[jump["tags"][0][0]][1]
    for i, raw in jump["tags"]:
        b = bytes.fromhex(raw)
        require(outside[i][1] == cursor and t.read(cursor, len(b)) == b, "JumpTable labels")
        cursor += len(b)
    for s in jump["messages"]:
        b = bytes.fromhex(s)
        require(t.read(cursor, len(b)) == b, "REVM decoder message")
        cursor += len(b)
    slot = outside[79][1]
    require(t.read(slot+8, 16) == struct.pack("<QQ", *jump["vtable"]) and
            [len(t.body(t.relative[slot+i])) for i in (0, 24)] == jump["method_sizes"],
            "formatter argument vtable")
    location = slot+32
    diag = model["arc"]["diagnostic"]
    options = location_list(t, *diag)
    pools["futex"] = options
    require(location in options, "adjacent futex Location")
    literal = b"internal error: entered unreachable code: invalid Once state"
    require(t.read(cursor, len(literal)) == literal, "Once message")
    sec = t.section(cursor)
    data = t.read(sec["address"], sec["size"])
    require(sec["name"] == ".rodata", "message section")
    copies = [sec["address"]+m.start() for m in re.finditer(re.escape(literal), data)]
    pools["messages"] = copies
    pairs = []
    for a in pools["signed"]:
        operands = t.external(a)
        pair = []
        for off, sym, _, _ in model["signed"]["fields"]:
            dest = operands[off][1]
            if sym.startswith(".rodata."):
                require(dest in copies, "outside message")
                pair.append(dest)
            elif sym.startswith(".data.rel.ro."):
                require(dest in options, "outside location")
                pair.append(dest)
            else:
                bind(targets, sym, dest)
        require(pair[:2] == pair[2:], "repeated outside diagnostic")
        pairs.append(pair[:2])
    for off, sym, k, _ in model["arc"]["fields"]:
        if k == 2:
            require(sym.startswith((".rodata.", ".data.rel.ro.")), "diagnostic symbol")
            bind(targets, sym, cursor if sym.startswith(".rodata.") else location)
    t.proof["arc_selection"] = dict(formatter=fmt, table=slot, literal_start=start,
                                    messages=copies, locations=options, outside_pairs=pairs,
                                    selected=[cursor, location])


def plan(t, model):
    pools = outside(t, model)
    imports = witness.imports(t)
    targets = {"_Unwind_Resume": imports["resume"], "memcpy": imports["memcpy"]}
    row_edges(t, model, pools, targets)
    concat(t, model, pools, targets)
    bytecode(t, model, pools, targets)
    slots = {sym: targets[sym] for name in ("arc", "concat", "receipts", "systems")
             for off, sym, k, v in model[name]["fields"] if k == 9 and sym != "memcpy"}
    for slot in slots.values():
        require(t.got(t.relative[slot]) == slot and t.relative[slot] in t.fdes, "runtime GOT")
    t.proof["runtime"] = {s: [p, t.relative[p]] for s, p in slots.items()}
    return targets, pools
