"""Build candidate link maps using disjoint evidence only."""

import struct

from image import CREATE, HUB, IP, MARKER, READER, RMP, SHARD, apply, body, datum, dispatch
from objects import field, one, require


def db(n, a, audit):
    got, ref = n.got, n.ref
    hub = a["hub"]
    free, panic, resume = got(0x635DE30), got(0x1680CAB), n.resume()
    require(ref(0x1692FF0, 0x15E) == ref(0x38C2E00, 0x311) == HUB and
            ref(0x5A64AA0, 0x4B95) == got(MARKER), "checkpoint callers")
    # Three independent completion paths pass the same marker, caller and writer.
    marker, caller, writer = one({
        (ref(f, m), ref(f, l), ref(f, w)) for f, m, l, w in (
            (0x2AD7140, 0x2609, 0x261E, 0x2628), (0x2CAD9B0, 0x381F, 0x382E, 0x3838),
            (0x44681E0, 0x325, 0x334, 0x33E))
    })
    require(marker == ref(0x1692FF0, 0x34) and writer == got(0x1505A50), "marker roles")
    require(n.read(n.ptr(caller), n.ptr(caller + 8)) == b"base/src/fu.rs"
            and n.ptr(caller + 16) == 256 + (23 << 32), "marker Location")
    require(datum(hub, 0x1E9) == datum(a["marker"], 0x24), "shared track_caller")
    # Table indexed by shard discriminant in the disjoint marker renderer.
    tab, lengths = ref(marker, 0x57), ref(marker, 0x62)
    names = [n.ptr(tab + j * 8) for j in range(3)]
    for slot, q, size in zip((0x27, 0x12, 0x3C), names, struct.unpack("<3Q", n.read(lengths, 24))):
        require(n.read(q, size) == datum(a["shard"], slot), "shard name")
    pad = got(0x167FA70)
    slice_fmt, shard_fmt, slash, alloc = one({
        tuple(ref(0x44681E0, x + shift) for x in (0x137, 0x148, 0x154, 0x165))
        for shift in (0, 0x127)
    })
    require(shard_fmt == got(SHARD) and slash == ref(0x1692AB0, 0x71)
            and n.read(slash, 5) == datum(hub, 0x13E) and alloc == got(0x141E3A0)
            and apply(a["str"], slice_fmt, [pad]) == n.text(slice_fmt), "restore path pair")
    # The stale-destination branch has an independent tagged removal caller.
    exists, remove, remove_fn = (ref(0x1502770, k) for k in (0xD, 0x21, 0x34))
    require(exists == got(0x1500A60) == ref(0x15024A0, 0x163)
            and remove == one(n.literals(datum(a["create"], 0x50)))
            and remove_fn == 0x1561530, "is_dir and remove_dir")
    mkdir, mkdir_error = ref(0x15024A0, 0x185), ref(0x15024A0, 0x198)
    require(mkdir == got(0x5C8F4C0) and n.read(ref(mkdir_error, 0x31), 13) == b"\x0censure_dirs ",
            "directory diagnostic")
    new, create, destroy = 0x1697060, 0x1696E00, got(0x5D34370)
    require(ref(new, 0x1F) == got(0x5D341D0) and ref(create, 0x111) == got(0x5D342B0),
            "rocksdb checkpoint native calls")
    convert = one(n.matches(a["from_rocks"]))
    require(apply(a["from_rocks"], convert, [got(0x5C8AFB0), 0x1696070, free, resume])
            == n.text(convert), "anyhow From<RocksErr>")
    cons = n.disjoint_fields(a["construct"], 0x1696070)
    require([cons[x] for x in (66, 136, 157, 163)] ==
            [got(0x6355830), got(0x141E251), resume, panic], "anyhow allocation")
    vt = [n.ptr(cons[8] + k) for k in range(0, 48, 8)]
    require(all(q in n.index for q in vt), "RocksErr anyhow vtable")
    audit["anyhow"] = dict(construct={hex(k): hex(v) for k, v in cons.items()}, methods=list(map(hex, vt)))
    # Build-mode LazyLock. Both disjoint bodies access the same data, state,
    # Once closure, caller Location and runtime entry in the same sequence.
    lazy, state, once, where, call_once = one({
        tuple(ref(p, k) for k in offsets) for p, offsets in (
            (0x1692FF0, (0x1A3, 0x1B9, 0x1C0, 0x1C7, 0x1D8)),
            (0x1696780, (0x5F, 0x72, 0x79, 0x80, 0x91)))
    })
    require(state == lazy + 24 == ref(0x1692FF0, 0x6C) == ref(0x1696780, 12)
            and call_once == got(0x5C87D50), "Once state")
    require(n.read(lazy, 32, ".data") == datum(hub, 0x187) and n.ptr(lazy) == 0x1568DE0
            and n.read(once, 40, ".data.rel.ro") == datum(hub, 0x2AC)
            and [n.ptr(once + k) for k in (24, 32)] == [0x1568980, 0x155FD80]
            and n.read(where, 24, ".data.rel.ro") == datum(hub, 0x2B3)
            and n.read(n.ptr(where), 76).endswith(b"/library/std/src/sync/once.rs"), "Once data")
    # Recover the one three-record db_hub Location cluster. Match the panic
    # sites by source order (directory, Option lookup, checkpoint result).
    path = one(n.literals(b"db/src/db_hub.rs"))
    loc = {k for k, v in n.dyn.items() if v == path and n.ptr(k + 8) == 16}
    first = one(k for k in loc if k + 24 in loc and k + 48 in loc)
    locations = [struct.unpack("<II", n.read(first + k + 16, 8, ".data.rel.ro")) for k in (0, 24, 48)]
    require(locations == [(62, 41), (66, 14), (68, 14)], "three db_hub Locations")
    require(body(a["drop_error"]) == n.text(0x1693220) and ref(0x1457040, 3) == got(0x14566A0),
            "anyhow drop and Debug")
    table = one(k for k, v in n.dyn.items() if v == 0x1693220 and n.ptr(k + 24) == 0x1457040)
    require(n.read(table, 32, ".data.rel.ro") == datum(hub, 0x243) == datum(hub, 0x26F),
            "anyhow vtable layout")
    prop = b"rocksdb.size-all-mem-tables"
    base = ref(0x1692FF0, 0xA7)
    msg = base + len(prop)
    error = datum(hub, 0x23C)
    require(n.read(base, len(prop) + len(error)) == prop + error and datum(hub, 0x268) == error,
            "adjacent panic text")
    audit["locations"] = dict(path=hex(path), records=locations, writer=hex(caller))
    now, unwrap = 0x5C842E0, got(0x1680C30)
    return {
        HUB: [now, exists, mkdir, slice_fmt, shard_fmt, slash, alloc, CREATE, free, lazy,
              now, 0x5C84210, marker, caller, writer, free, mkdir_error, msg, table, first, unwrap,
              msg, table, first + 48, unwrap, lazy, lazy, once, where, call_once, first + 24,
              got(0x1680C10), free, resume, free, resume, panic, resume, panic],
        MARKER: [marker, caller, writer, free, free, resume],
        SHARD: [names[1], pad, names[0], pad, names[2], pad],
        CREATE: [new, exists, remove, remove_fn, create, destroy, convert, destroy, convert, destroy, resume],
    }, (msg + len(error) + 3) & ~3


def reader(n, a, audit, jump):
    obj, old = a["reader"], a["earlier"]
    require(n.ref(0x1725FE0, 3) == n.got(READER), "reader Display adapter")
    require(dispatch(obj, 14, READER, jump) == n.read(jump, 20), "reader case table")
    require(body(old) == body(obj) and field(old, 96)[3] == field(old, 204)[3]
            and field(obj, 96)[3] != field(obj, 204)[3], "String reuse control")
    require("5debug" in field(a["join"], 8)[3] and "Display" in field(a["old_join"], 5)[3]
            and body(a["old_join"]) != body(a["join"]), "earlier Join callback")
    compatible = {
        "join": thunks(n, a["join"], 0x14566A0),
        "u64": n.matches(a["u64"]),
        "string_display": thunks(n, a["string_display"], 0x167FA70),
    }
    io = thunks(n, a["rmp_io"], 0x5CA7EA0)
    refs = n.incoming(io + sum(compatible.values(), []))
    audit["outside_refs"] = {hex(pc): sites for pc, sites in refs.items()}
    # The disjoint String wrapper is shared by directory and restore.
    string = n.ref(0x1692BF0, 0x13)
    require(string == n.ref(0x44681E0, 0x48), "restore String reference")
    join, integer, rocks = [one(p for p in compatible[key] if not refs[p])
                            for key in ("join", "u64", "string_display")]
    for key, choices in compatible.items():
        audit[key] = list(map(hex, choices))
    require(rocks == (CREATE + 264 + 15) & ~15 and integer + 256 == n.ref(0x44681E0, 0x137),
            "local reader specialization neighbors")
    require(n.ref(join, 6) == n.got(0x14566A0) and
            apply(a["join"], join, [n.got(0x14566A0)]) == n.text(join), "anyhow Debug")
    nums = n.disjoint_fields(a["u64"], integer)
    require(nums[239] == n.got(0x167E9D0) and n.read(nums[19], 200) == datum(a["u64"], 19),
            "decimal digit pairs and pad_integral")
    for pc, key in [(string, "string_display"), (rocks, "rocks_display")]:
        require(apply(a[key], pc, [n.got(0x167FA70)]) == n.text(pc), "String pad")
    fields = [jump]
    for cb, off in zip([integer, string, join, rocks, integer], (0x3D, 0x73, 0xA9, 0xDF, 0x115)):
        fields += [cb, one(n.literals(datum(obj, off))), n.got(0x1680500)]
    return fields


def thunks(n, obj, target):
    slot = n.got(target)
    return [pc for pc in n.matches(obj) if apply(obj, pc, [slot]) == n.text(pc)]


def rmp(n, a, audit):
    obj, outer = a["rmp"], a["outer"]
    require(body(obj) == body(a["string"]) and "repr_bitpacked" in field(a["rmp_io"], 5)[3],
            "nested I/O identity")
    require(body(a["rmp_io"]) != body(a["string_debug"]), "negative payload model")
    io = thunks(n, a["rmp_io"], 0x5CA7EA0)
    cases = n.literals(datum(obj, 76))
    data_names = n.literals(datum(obj, 46))
    data = one(t for t in data_names if t % 16 == 0 and n.read(t + 16, 4) != b"Zero")
    require(len(cases) == 3 and all(n.read(t - 12, 32) == b"InvalidInputInvalidDataWriteZero"
                                    for t in data_names if t != data), "isolated data name")
    result, parents = {}, {}
    for p in n.matches(outer):
        v = n.disjoint_fields(outer, p)
        require(n.read(v[46], 20) == dispatch(outer, 46, p, v[46]), "encode::Error cases")
        for key, item in outer["data"].items():
            if not item["refs"]:
                lit = bytes.fromhex(item["hex"])
                require(n.read(v[int(key, 16)], len(lit)) == lit, "encode::Error literal")
        child = v[0x99]
        require(child in RMP and child == v[0x2D0], "both InvalidValueWrite arms")
        require(v[0x163] == v[0x26D] and v[0xFC] == v[0x207], "parent string paths")
        for key, dest in [("slice_debug", v[0x163]), ("string_debug", v[0xFC])]:
            require(apply(a[key], dest, [n.got(0x1689750)]) == n.text(dest), "other string paths")
        # Duplicate copies. Use the parent Debug<&str> code cluster and its
        # InvalidValueWrite literal as independent placement predictors.
        helper = min(io, key=lambda q: abs(q - v[0x163]))
        require(n.ref(helper, 3) == n.got(0x5CA7EA0), "io::Error Debug")
        if child == RMP[0]:
            require(helper == n.ref(0x26A08A0, 0xC1) == n.ref(0x26A08A0, 0x247)
                    and n.read(n.ref(0x26A08A0, 0x77), 2) == b"Io", "independent Io formatter")
        else:
            require(not audit["outside_refs"][hex(helper)], "other I/O copies")
        marker = min(cases, key=lambda addr: abs(addr - v[0x52]))
        require(len({abs(addr - v[0x52]) for addr in cases}) == 3, "unique closest name")
        vt = v[0x1F3]
        require(vt == v[0x259] == v[0x2BC] and n.read(vt, 48, ".data.rel.ro") == datum(obj, 232)
                and [n.ptr(vt + i) for i in (24, 32, 40)] == [0x1686BD0, 0x1686B70, 0x168AA10],
                "PadAdapter layout and methods")
        vals = [data, marker, v[0x79], helper, v[0x1AD], vt, helper, v[0x2E5], v[0x2FF]]
        for off, q in zip([46, 76, 122, 166, 277, 307], [vals[i] for i in (0, 1, 2, 4, 7, 8)]):
            lit = datum(obj, off)
            require(n.read(q, len(lit)) == lit, "child punctuation")
        require(result.setdefault(child, vals) == vals, "parent disagreement")
        parents[hex(p)] = {hex(k): hex(q) for k, q in v.items()}
    require(len(parents) == 7 and set(result) == set(RMP), "seven disjoint rmp-serde callers")
    require({v[1] for v in result.values()} == set(cases), "all three marker copies")
    audit.update(outer=parents, io_candidates=list(map(hex, io)), markers=list(map(hex, cases)))
    return result


def ipv4(n, a, audit):
    # The error branch passes a twenty-byte ID, four-byte IP and optional peer.
    p = 0x5AA86A0
    branch = n.text(p)[0x18A:0x1FE]
    require(branch.startswith(bytes.fromhex("488d4701488d4f154883c719")), "offsets 1, 21, 25")
    tpl = b"\x1bValidator and IP mismatch: \xc0\x01 \xc0\x04 != \xc0\0"
    require(n.read(n.ref(p, 0x1EB), len(tpl)) == tpl and n.ref(p, 0x1C4) == IP
            and n.ref(p, 0x1D8) == 0x4D9B540 and n.ref(0x4D9B540, 0x9E) == 0x5A2D200,
            "validator/IP mismatch arguments")
    compact = n.ref(n.ref(p, 0x1AE), 31)
    write = n.ref(p, 0x1F7)
    require(n.read(compact, 2) == datum(a["ip"], 41) and write == n.got(0x1680500), "compact fmt")
    cbs = thunks(n, a["ip_callback"], 0x16885F0)
    # Both emitted methods use the same compiler callback. Only one 58-byte
    # non-reference formatter on the target reaches the Ipv4Addr thunk family.
    peer, cb = one((pc, q) for pc in n.matches(a["ip_value"]) for q in cbs
                   if apply(a["ip_value"], pc, [q, compact, write]) == n.text(pc))
    require(n.ref(peer, 16) == cb and n.ref(cb, 3) == n.got(0x16885F0), "paired IPv4 formatter")
    require(n.ref(0x2AD7140, 0x1163) == n.ref(0x4FACA70, 0x26E) == n.got(peer),
            "ABCI and home node callers")
    require(n.read(n.ref(0x2AD7140, 0x1189), 18) == b"\x11abci_stream from ", "ABCI stream")
    audit["ip"] = dict(candidates=list(map(hex, cbs)), peer=hex(peer), branch=branch.hex())
    return [cb, compact, write]


def predict(n, a):
    audit = {}
    bases, table = db(n, a, audit)
    bases[READER] = reader(n, a, audit, table)
    bases.update(rmp(n, a, audit))
    bases[IP] = ipv4(n, a, audit)
    audit["outside_instructions"] = n.edges
    return bases, audit
