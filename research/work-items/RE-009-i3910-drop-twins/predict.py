"""Use only redacted #115 and unlinked compiler inputs to assign operands."""
from collections import defaultdict
from functools import cache
import re
import struct

from byte_progress import require
from capture import sha
from verify import operands


def one(values, reason):
    values = set(values)
    require(len(values) == 1, f"ambiguous {reason}: {values}")
    return values.pop()


def nearest(origin, pool):
    distance = min(abs(origin-v) for v in pool)
    return one((v for v in pool if abs(origin-v) == distance), "distance")


def raw(row):
    return bytes.fromhex(row["raw"])


def relas(row):
    return [dict(offset=k, width=4, kind=t, addend=a) for k, t, a, _ in row["fields"]]


def place(row, start, bindings):
    out, covered = bytearray(raw(row)), set()
    require(set(bindings) == {k for k, *_ in row["fields"]}, "field coverage")
    for off, kind, addend, _ in row["fields"]:
        require(type(off) is int and kind in (2, 4, 9) and addend == -4
                and out[off:off+4] == bytes(4) and covered.isdisjoint(range(off, off+4)), "RELA")
        covered.update(range(off, off+4))
        struct.pack_into("<i", out, off, bindings[off] - start - off + addend)
    return bytes(out)


def predict(n, held, compiler, common):
    """n has no measured bodies, FDE records or cached instruction streams."""
    templates = compiler["bodies"]
    plan, notes, witnesses = {}, {}, {}
    groups = defaultdict(set)
    for pc, size in held.items():
        groups[size].add(pc)
    buckets = defaultdict(list)
    for addr, fd in n.fdes.items():
        buckets[fd["end"]-addr].append(addr)
    require(set(n.fdes).isdisjoint(held), "unredacted table")

    @cache
    def body(addr):
        require(addr in n.fdes and all(addr >= p+l or n.fdes[addr]["end"] <= p
                                       for p, l in held.items()), f"overlap {addr:#x}")
        return n.body(addr)

    @cache
    def decode(addr):
        data = body(addr)
        witnesses[hex(addr)] = dict(length=len(data), sha256=sha(data))
        return n.disassemble(addr, data)

    @cache
    def fields(addr):
        return {k: v for k, (_, v) in operands(decode(addr), addr, n.fdes[addr]["end"]).items()}

    def matches(key, addr):
        row = templates[key]
        if addr not in n.fdes or n.fdes[addr]["end"]-addr != len(raw(row)):
            return False
        blob = bytearray(body(addr))
        for off, *_ in row["fields"]:
            blob[off:off+4] = bytes(4)
        if blob != raw(row):
            return False
        require(sorted(fields(addr)) == [f[0] for f in row["fields"]], key+" witness offsets")
        return True

    @cache
    def census(key):
        return sorted(a for a in buckets[len(raw(templates[key]))] if matches(key, a))

    def apply(pc, role, bindings, reason, **evidence):
        require(pc in held and pc not in plan and held[pc] == len(raw(templates[role])), role)
        plan[pc] = dict(role=role, bindings=bindings, basis=reason, evidence=evidence,
                        prediction=place(templates[role], pc, bindings).hex())

    # Index only direct e8/e9 edges into a bounded set. Validate against actual
    # instruction boundaries inside the disjoint caller's complete FDE.
    routes = census("route5")
    new_sites = census("format_new")
    allowed = set(held) | set(routes) | set(new_sites) | set(census("buffer"))
    incoming = defaultdict(list)
    text = n.section(routes[0])
    base = text["address"]
    data = n.read(base, text["size"])
    from bisect import bisect_right
    starts = sorted(n.fdes)
    for m in re.finditer(b"[\xe8\xe9]", data):
        end = m.start()+5
        if end > len(data):
            continue
        dest = base + end + struct.unpack_from("<i", data, end-4)[0]
        if dest not in allowed:
            continue
        site = base+m.start()
        owner = starts[bisect_right(starts, site)-1]
        if site < n.fdes[owner]["end"] and fields(owner).get(site-owner+1) == dest:
            incoming[dest].append((owner, site-owner+1))

    sd, resume, cleanup = (common[k] for k in ("_rjem_sdallocx", "_Unwind_Resume", "cleanup"))
    # The main body releases a buffer, tests capacity, then closes the same
    # descriptor. Use the finalizer called on that main path for the unwind copy.
    writer_shapes = {370: (90, 294), 369: (89, 293), 360: (80, 284), 228: (76, 190), 213: (61, 175)}
    writers = set()
    for a in sorted(groups[103] | set(census("buffer"))):
        (b, unwind), = incoming[a]
        initial, exceptional = writer_shapes[len(body(b))]
        f = fields(b)
        require(unwind == exceptional and f[unwind] == a and
                list(f.values())[:3] == [0x14c3950, 0x1533e80, 0x14c4d00], "stream preparation")
        writer = f[initial]
        release, close = (initial+21, initial+30) if len(body(b)) > 300 else (initial+20, initial+29)
        require(f[release] == sd and f[close] == common["close"], "main close")
        writers.add(writer)
        keys = list(fields(writer).values())
        require((len(body(writer)) == 482 or matches("writer", writer))
                and keys[:2] == [common["write"], common["__errno_location"]], "file finalizer")
        bindings = {23: writer, 43: sd, 59: f[close], 82: sd, 91: f[close], 99: resume}
        if a in held:
            apply(a, "buffer", bindings, "normal-release", caller=b, normal=initial, unwind=unwind)
        else:
            require(place(templates["buffer"], a, bindings) == body(a), "outside buffer control")
    notes["file_finalizers"] = sorted(writers)
    require(len(writers) == 5, "file helper pool")

    # Three inlined normal paths in the enclosing table owner must agree on
    # the final Arc edge; the two exceptional edges call one held destructor.
    db_slots = set()
    for a in sorted(groups[50]):
        b = one((b for b, _ in incoming[a] if len(body(b)) == 190), "table caller")
        f = fields(b)
        require([f[k] for k in (160, 172)] == [a, a] and
                [f[k] for k in (23, 64, 105)] == [sd]*3, "table cleanup pair")
        slot = one((f[k] for k in (43, 84, 135)), "three normal Arc releases")
        db_slots.add(slot)
        apply(a, "table", {20: sd, 44: slot}, "three-normal-edges", caller=b)
    db = one(db_slots, "database Arc")
    require(all(fields(a) == {20: sd, 44: db} for a in census("table")), "outside table controls")

    # Read actual callers, never earlier placed hub predictions. DISJOINT:
    # the four measured iterator bodies do not enter the bulk_push test.
    hubs = []
    for b in census("bulk"):
        f = fields(b)
        arc = one((f[k] for k in (290, 923, 1675, 1703)), "bulk Arc")
        into, option, dedup = (f[k] for k in (888, 1622, 1713))
        require(matches("option", option) and fields(option)[27] == arc, "option field")
        group = dict(caller=b, into=into, option=option, dedup=dedup, arc=arc)
        hubs.append(group)
        for a, role, bindings in (
            (dedup, "dedup", {12: into, 53: arc, 72: option, 80: resume, 86: cleanup}),
            (into, "into", {45: arc, 125: sd, 167: sd, 175: resume, 220: cleanup}),
        ):
            if a in held:
                apply(a, role, bindings, "bulk-push", **group)
            else:
                require(place(templates[role], a, bindings) == body(a), "outside hub controls")
    require(len(hubs) == 4, "four bulk specializations")
    notes["hubs"] = hubs
    home = one((x["arc"] for x in hubs if x["arc"] != db), "other hub slot")

    # Disjoint RocksDB specializations, including both types of block cleanup.
    blocks, options = census("block"), census("options")
    require(len(blocks) == 10 and len(options) == 6, "RocksDB groups")
    cache_slot = one((fields(x)[26] for x in blocks), "cache")
    env = one((fields(x)[28] for x in options), "environment")
    require([n.relative[v] for v in (cache_slot, env)] == [0x5c414a0, 0x5c41470], "native drops")
    notes["options"] = dict(blocks=blocks, outside=options, cache_slot=cache_slot, env=env)
    for a in sorted(set(options) | groups[161]):
        block = max(x for x in blocks if x < a)
        f = {28: env, 53: cache_slot, 94: cache_slot, 135: cache_slot,
             143: block, 151: resume, 157: cleanup}
        if a in held:
            require(len(incoming[a]) >= 2, "option users")
            apply(a, "options", f, "nearest-earlier-block", callers=incoming[a])
        else:
            require(place(templates["options"], a, f) == body(a), "outside options controls")
    release, = groups[44]
    vector, = groups[221]
    users = {b for b, _ in incoming[vector]}
    require(len(users) == 2, "independent descriptor users")
    shared = one((a for a in groups[161] if all(list(fields(b).values()).count(a) == 4 for b in users)),
                 "descriptor option")
    require(shared == nearest(release, set(options) | groups[161]), "local scalar release")
    destroy = one((fields(a)[31] for a in census("release")), "native option destruction")
    require(n.relative[destroy] == 0x5d35930, "destroy helper")
    for a in census("descriptors"):
        f = fields(a)
        require(f[28] == destroy and f[65] in options and f[174] in census("release")
                and fields(f[174]) == {21: sd, 31: destroy, 40: f[65]}, "outside descriptors")
    apply(release, "release", {21: sd, 31: destroy, 40: shared}, "descriptor-and-options", users=sorted(users))
    apply(vector, "descriptors", {28: destroy, 35: sd, 65: shared, 131: sd, 174: release, 203: sd,
                                  211: resume, 217: cleanup}, "paired-descriptor", users=sorted(users))

    # Both the main map and its unwind guard call dying_next twice and
    # share the same Arc slot. Outside maps leave three unreferenced guards.
    guards = {a: fields(a) for a in census("map_guard")}
    for f in guards.values():
        require(f[21] == f[71] and f[21] in n.fdes, "iterator agreement")
        decode(f[21])
    def map_fields(g):
        f = guards[g]
        return {98: f[21], 114: f[38], 135: f[71], 196: g, 204: resume, 210: cleanup}
    used = set()
    for a in census("map"):
        guard = fields(a)[196]
        require(fields(a) == map_fields(guard), "outside map controls")
        used.add(guard)
    free = set(guards)-used
    require(len(free) == 3, "guard pool")
    arc, = census("wide_arc")
    wide = one((guards[g][38] for g in free if n.relative[guards[g][38]] == arc), "wide Arc")
    notes["guards"] = dict(pairs=guards, consumed=sorted(used), wide=wide, hub=home)
    for a in sorted(groups[214]):
        branches = [b for b, _ in incoming[a] if len(body(b)) == 163]
        if branches:
            b, = branches
            require(fields(b)[21] == a, "map arm")
            alt = fields(b)[35]
            require(len(body(alt)) == 394 and [fields(alt)[i] for i in (104, 245, 376)] == [wide]*3,
                    "alternate storage form")
            guard = nearest(a, [x for x in free if guards[x][38] == wide])
            apply(a, "wide", map_fields(guard), "paired-arm-and-local-guard", parent=b, other=alt)
        else:
            guard = one((x for x in free if guards[x][38] == home), "hub guard")
            require(len({b for b, _ in incoming[a] if len(body(b)) == 40}) == 2, "hub owner pair")
            apply(a, "map", map_fields(guard), "remaining-hub-guard", callers=incoming[a])
    require({plan[a]["bindings"][196] for a in groups[214]} == free, "guard assignment")

    # The sole caller reaches another drop of a three-route aggregate.
    # Use the common layout to transfer route order and Arc, while selecting
    # local route children by the independent pending-tree release widths.
    a, = groups[160]
    (b, off), = incoming[a]
    require(len(body(b)) == 305 and off == 287, "factory user")
    outer = n.relative[fields(b)[0x26]]
    reader = n.relative[fields(outer)[0x1c6]]
    sibling, = census("current")
    require(fields(reader)[0x33a] == sibling, "factory path")
    h = fields(sibling)
    hub = h[68]
    require(n.relative[hub] == 0x457c3f0, "aggregate Arc")
    def aggregate(x, y, z):
        return {8: x, 20: y, 32: z, 68: hub, 101: y, 113: z, 142: hub, 150: resume, 156: cleanup}

    def sizes(insns):
        return [i.operands[1].imm for i in insns if i.mnemonic == "mov" and i.op_str.startswith("esi, 0x")]

    widths = ("5", "8", "14")
    patterns = {k: sizes(n.disassemble(0, raw(templates["tree"+k]))) for k in widths}
    src = [h[k] for k in (8, 20, 32)]
    require(all(r in routes for r in src) and h == aggregate(*src), "sibling aggregate")
    writer = nearest(a, {fields(r)[60] for r in routes})
    local = [r for r in routes if fields(r)[60] == writer]
    require(len(routes) == 31 and len(local) == 5, "local group")
    siblings = {}
    for r in src+local:
        f = fields(r)
        require(f == {24: sd, 44: db, 60: f[60], 85: f[85], 112: f[60], 135: f[85],
                      143: resume, 149: cleanup}, "route group")
        tree = f[85]
        require(len(body(tree)) == 849, "pending tree drop")
        siblings[r] = dict(writer=f[60], tree=tree, sizes=sizes(decode(tree)), users=incoming[r])
    require([siblings[r]["sizes"] for r in src] == list(patterns.values()), "sibling route order")
    require(len({siblings[r]["writer"] for r in src}) == 1, "sibling writer")
    available = [r for r in local if not incoming[r] and r not in n.relative.values()]
    require(len(available) == 3, "no other direct or RELATIVE users")
    occupied = one((u for r in local if r not in available for u, _ in incoming[r]), "alternate owner")
    require(len(body(occupied)) == 288 and all(len(incoming[r]) == 2 for r in set(local)-set(available)),
            "already used routes")
    children = [one((r for r in available if siblings[r]["sizes"] == patterns[k]), k) for k in widths]
    apply(a, "current", aggregate(*children), "factory-and-route-sizes", path=[b, outer, reader, sibling],
          patterns=patterns, routes=siblings, local_writer=writer, other_aggregate=occupied)

    # Recover the two ZST argument classes from calls before either constructor.
    def source_file(location, text):
        require(n.read(location+8, 8) == struct.pack("<Q", len(text)) and
                n.read(n.relative[location], len(text)) == text, "source path")

    type_labels = {
        "integer": (35, b"TryFromIntError", b"out of range integral type conversion attempted"),
        "format": (14, b"Error", b"an error occurred when formatting an argument"),
    }
    for a in sorted(groups[152]):
        (entry, off), = incoming[a]
        require(entry in new_sites and off == 21 and fields(entry)[off] == a, "anyhow entry")
        users = incoming[entry]
        if len(users) == 1:
            (caller, pos), = users
            key = "integer"
            prior = [(i.mnemonic, i.op_str) for i in decode(caller) if pos-7 <= i.address-caller < pos-1]
            require(pos == 0x3b7 and prior[0] == ("shr", "rax, 0x20") and prior[1][0] == "je",
                    "checked narrowing branch")
            source_file(fields(caller)[0x53d], b"net_utils/src/tcp/write.rs")
        else:
            key = "format"
            require(len(users) == 6 and len({b for b, _ in users}) == 2, "formatters")
            for b, pos in users:
                f = fields(b)
                require(sum(n.relative.get(f.get(pos-delta)) == 0x1680500 for delta in (9, 13)) == 1,
                        "fmt::write before new")
            source_file(fields(min(b for b, _ in users))[0x23e], b"base/src/curl.rs")
        require(matches(key+"_new", entry), "typed constructor")
        kind = compiler["tables"][key]["type_id"]
        labels = ("drop", "ref", "box", "cast", "front", "backtrace")
        valid, rejected = {}, {}
        casts = set(census(key+"_cast"))
        for place_va, x in n.relative.items():
            if x not in casts or n.read(fields(x)[8], 16).hex() != kind:
                continue
            base = place_va - 24
            slots = [n.relative.get(base+i*8) for i in range(6)]
            failures = [k for k, dest in zip(labels, slots) if not matches(key+"_"+k, dest)]
            if failures:
                rejected[base] = failures
            else:
                valid[base] = slots
        require(len(valid) == 2, "method families")
        v = one((min(valid, key=lambda p: abs(valid[p][i]-entry)) for i in range(6)), "local method group")
        require(all(nearest(entry, {s[i] for s in valid.values()}) == valid[v][i]
                    for i in range(6)), "nearest votes")
        methods = valid[v]
        trait = fields(methods[1])[7]
        require(n.read(trait, 24) == struct.pack("<QQQ", 0, 0, 1) and trait not in n.relative,
                "zero sized error")
        debug, display = (n.relative[trait+i] for i in (24, 32))
        at, name, msg = type_labels[key]
        require(n.read(fields(debug)[at], len(name)) == name and n.read(fields(display)[6], len(msg)) == msg,
                "Debug and Display")
        shared = one((fields(methods[i])[18] for i in (0, 4)), "shared cleanup")
        decode(shared)
        apply(a, key, {8: v, 50: common["_rjem_malloc"], 112: common["oom"], 134: shared,
                       142: resume, 148: cleanup}, "caller-type-and-local-methods", constructor=entry,
              users=users, methods=valid, rejected=rejected, type_id=kind, trait=trait, debug=debug,
              display=display, name=name.decode(), message=msg.decode())
    require(set(plan) == set(held), "coverage")
    return plan, notes, witnesses
