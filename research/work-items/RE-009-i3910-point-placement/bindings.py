"""RE-009 #3910. Predict displacements from disjoint instructions, data and compiler records."""
import json
from pathlib import Path
import struct
import sys

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_OP_IMM

from objects import HERE, canonical, require, word

sys.path.insert(0, "research/work-items/RE-009-i3910-archive-cleanup")
import census as prior
from check import SHA, addresses, one, sha
from visitor import data, read, secs

DECODE, POINT, DIAG, POLL, TWIN = 0x26985d0, 0x2698f40, 0x29b0880, 0x2a191e0, 0x2c7f720
LOOKUP, FORWARD, GROUP = 0x5b57740, 0x5b57860, 0x5b57a00
ROUTES = (0x51b2d90, 0x5b0a510, 0x5b0d4b0, 0x5b27940)
WINDOWS = (DECODE, POINT, DIAG, POLL, TWIN, *ROUTES, LOOKUP, FORWARD, GROUP)
WORK = Path("research/work-items")
CS = Cs(CS_ARCH_X86, CS_MODE_64)
CS.detail = True
DYNAMIC, RESUME = addresses(data, secs)


def packet(name):
    return WORK / ("RE-009-" + name)


def metadata(name, filename="records.json"):
    return json.loads((packet(name)/filename).read_bytes())


def role(a):
    if a in ROUTES:
        return "route4" if a == ROUTES[1] else "route8"
    return {DECODE: "decode", DIAG: "join", TWIN: "join", GROUP: "group",
            POLL: "poll", POINT: "point", FORWARD: "forward", LOOKUP: "lookup"}[a]


def sources():
    """Read original unplaced code and ELF fields, never the prior resolution columns."""
    objects = json.loads((HERE/"objects.json").read_bytes())
    out = {}
    for a in WINDOWS:
        obj = objects[role(a)]
        out[a] = (bytes.fromhex(obj["body"]), obj["fields"], obj)
    require(sha(out[LOOKUP][0]) == metadata("i3910-archive-lookup-writer", "census.json")
            ["records"][0]["source_body_sha256"], "serializer input")
    # Same forwarder, two real codegen contexts. Compare their unplaced
    # instruction bytes, full exception data and the extra trailer independently.
    prev = metadata("i3910-archive-forward", "census.json")["records"][0]
    raw, fields, out_frame = out[FORWARD]
    f = bytes.fromhex(prev["source_frame"])
    g = bytes.fromhex(out_frame["fde"])
    require(sha(raw) == prev["source_body_sha256"] and
            fields == [[r["offset"], canonical(r["symbol"]), r["kind"], r["addend"]]
                       for r in prev["relocations"]], "changed forwarding body")
    require(prev["source_cie"] == out_frame["cie"] and prev["lsda"] == out_frame["lsda"]
            and len(f) == 88 and len(g) == 84 and f[4:] == g[4:]+bytes(4),
            "forwarding FDE control")
    print("forwarder compiler FDE", len(f), "solo", len(g), "with batch caller, same body and LSDA")
    return out


def earlier(name, start):
    r = one(r for r in metadata(name)["records"] if r["start"] == start)
    n, offset = r["end"]-start, r["source_offset"]
    body = bytes.fromhex((packet(name)/"rebuilt.hex").read_text())[offset:offset+n]
    require(len(body) == n and sha(body) == r["source_body_sha256"], "prior object")
    refs = r.get("bindings", r.get("references"))
    fields = [[f["offset"], canonical(b["symbol"]), f["kind"], f["addend"]]
              for f, b in zip(r["relocations"], refs, strict=True)]
    return body, fields


def sibling(a):
    require(a not in WINDOWS, "cannot use a subject as an independent witness")
    return read(a, prior.extent(a))


def edge(a, offset):
    """Decode from the other function's entry to exclude interior-byte false xrefs."""
    for ins in CS.disasm(sibling(a), a):
        if ins.address == a+offset:
            if ins.mnemonic in ("call", "jmp") and ins.operands[0].type == X86_OP_IMM:
                return ins.operands[0].imm
            require("rip" in ins.op_str, "expected disjoint RIP reference")
            return ins.address+ins.size+ins.disp
    raise ValueError(f"missing witness {a:#x}+{offset:#x}")


def slot(value):
    got = secs[".got"]
    return one(a for a, target in DYNAMIC.items() if target == value and
               got["address"] <= a < got["address"]+got["size"])


def unique_in_rodata(value):
    sec = secs[".rodata"]
    b = read(sec["address"], sec["size"])
    off = b.index(value)
    require(b.find(value, off+1) < 0, "nonunique literal")
    return sec["address"]+off


def location(path, line, col):
    dest = unique_in_rodata(path)
    tail = struct.pack("<QII", len(path), line, col)
    return one(a for a, v in DYNAMIC.items() if v == ("relative", dest)
               and read(a+8, 16) == tail)


def dispatch_base(a):
    # Two disjoint, instruction-aligned RIP references bound each contribution.
    if a == DECODE:
        lo, hi = edge(0x2696620, 0x24e), edge(0x269b140, 0xb)
        require(lo-edge(0x26964e0, 0x92) == 28, "other seven-cell array")
        b = lo+28
        require(b+28 == hi, "decode table extent")
    else:
        require(a == POLL, "unexpected dispatch")
        lo, hi = edge(0x2a0e800, 0x1e), edge(0x2a19940, 0xe)
        b = lo+16
        require(b+32 == hi, "poll table extent")
    return b


def same(sites):
    return one({edge(a, off) for a, off in sites})


def signatures():
    sizes = {354, 747, 12255, 1840, 1967, 1355, 555, 95}
    starts = {n: [] for n in sizes}
    for a in prior.FDE:
        if a not in WINDOWS and (n := prior.extent(a)) in starts:
            starts[n].append(a)

    def single(n, check):
        return one(a for a in starts[n] if check(a, sibling(a)))

    def call(a, b, site, dest):
        raw = b[site:site+5]
        return raw[0] == 0xe8 and a+site+5+word(raw, 1) == dest

    # Independent caller and task table root from archive-task-ownership.
    run = 0x2b2be60
    require(edge(run, 0x218) == POINT, "point task")
    vtable = one(a for a, val in DYNAMIC.items() if val == ("relative", run)
                 and DYNAMIC.get(a+24) == ("relative", 0x2b16f30)
                 and read(a+56, 24) == struct.pack("<QQQ", 0x420, 32, 48))
    spawn = single(747, lambda a, b: a+0xc8+word(b, 0xc4) == vtable)
    require(edge(spawn, 0xc1) == vtable, "spawn vtable reference")
    # JoinHandle::poll calls slot +24, tests Pending tag 4, then copies one 992-byte row.
    poll = single(354, lambda a, b: b"\xba\xe0\x03\0\0" in b and edge(a, 0xb8) ==
                  slot(("glob", "memcpy")) and b"\xff\x50\x18" in b and
                  b"\x83\x7c\x24\x18\x04" in b)
    archive = single(12255, lambda a, b: all(call(a, b, site, 0x17b82e0)
                                            for site in (0x1d4, 0x81d)))
    write_uint = edge(0x4d6d890, 0x1b5)
    stores = []
    for n, enc, first, second, submit in [
        (1840, write_uint, 0x3de, 0x573, 0x5d2),
        (1967, LOOKUP, 0x3d8, 0x597, 0x61d),
        (1355, 0x5af60d0, 0x224, 0x2f6, 0x46a),
    ]:
        stores.append(single(n, lambda a, b: call(a, b, first, enc)
                             and call(a, b, second, enc) and call(a, b, submit, 0x58287c0)))
    system = edge(0x57e3180, 0x65)
    event = single(555, lambda a, b: b"\x48\x8b\x47\x40" in b and
                   any(i.mnemonic == "call" and i.op_str == hex(system)
                       for i in CS.disasm(b, a)))
    # Compare both real nested-future compiler bodies. Their state and
    # JoinHandle offsets differ even though their two call slots coincide.
    drops = []
    for start in (0x29ec2f0, 0x29ec150):
        raw, rels = earlier("node115-archive-joins", start)
        mask = {r[0]+j for r in rels for j in range(4)}
        drops.append(single(95, lambda a, b: all(u == v or i in mask
                                                 for i, (u, v) in enumerate(zip(raw, b)))))
    require(drops[1] == edge(0x2a0acc0, 0x5dd) != drops[0], "range-task control")
    print("task table", hex(vtable), "spawn", hex(spawn), "poll", hex(poll),
          "cleanup", [hex(a) for a in drops])
    print("stores", [hex(a) for a in stores], "event drop", hex(event))
    return archive, spawn, poll, drops[0], stores, event


def disjoint_slots():
    """Two independent index readers carry the same stored-error operands."""
    def readers(tx, height):
        return same([(0x2698760, tx), (0x2698b20, height)])

    format_error = readers(0x288, 0x2d4)
    require(read(format_error, 6) == b"\xc0\x02: \xc0\0", "diagnostic format")
    got = {
        "rocksdb_pinnableslice_value": (0x5d35050, readers(0x16e, 0x168)),
        "rocksdb_pinnableslice_destroy": (0x5d35010, readers(0x1c9, 0x257)),
        "rmp_serde..decode..Error$u20$as": (0x5c3ee30, readers(0x26b, 0x2b7)),
        "Writer5daily": (0x1546700, same([(0x57c58d0, 0x253), (0x57c6110, 0x253)])),
        "Writer6hourly": (0x1546000, same([(0x57c58d0, 0x266), (0x57c6110, 0x266)])),
        "Utc3now": (0x1629690, edge(0x51fc3e0, 0x4f)),
    }
    slots = {}
    for symbol, (dest, operand) in got.items():
        require(slot(("relative", dest)) == operand and dest in prior.FDE, "GOT reader")
        slots[symbol] = operand
    # The remaining library endpoints have separately registered source bodies.
    for token, address in [
        ("_rjem_sdallocx", 0x635de30), ("panic_in_cleanup", 0x1680cab),
        ("format_inner", 0x141e3a0), ("JoinError$u20$as", 0x5ce1860),
        ("panic_const_async_fn_resumed_panic", 0x1681e80),
        ("28panic_const_async_fn_resumed", 0x1681e60), ("9drop_slow", 0x1697b60),
    ]:
        require(address in prior.FDE, "library body")
        slots[token] = slot(("relative", address))
    slots["memcpy"] = slot(("glob", "memcpy"))
    return slots, format_error, readers


def contract():
    """Derive operands without consulting the twelve subject bodies or their target edges."""
    witnesses = json.loads((HERE/"witnesses.json").read_bytes())
    for a, end, ident, digest, _ in witnesses:
        body = sibling(a)
        require(a+len(body) == end and sha(body) == digest, "witness " + ident)
    slots, template, readers = disjoint_slots()
    archive, spawn, poll, nested, stores, event = signatures()
    fmt = same([(0x2a0acc0, 0x21f), (0x2a04070, 0x34e), (0x2cb1eb0, 0x2f1)])
    task = same([(0x2a0acc0, 0x309), (0x2a225c0, 0x41f), (0x2a2a0e0, 0x43a)])
    base = same([(0x2a0acc0, 0x524), (0x2a225c0, 0xbed), (0x2a2a0e0, 0x1459)])
    for addr, line, col in ((task, 116, 5), (base, 111, 16)):
        require(read(addr+8, 16) == struct.pack("<QII", 14, line, col)
                and read(DYNAMIC[addr][1], 14) == b"base/src/lu.rs", "shared Location")
    label = edge(0x2a0acc0, 0x213)
    require(DYNAMIC[label][0] == "relative", "archive label")
    point = location(b"db/src/block_reader.rs", 27, 70)
    dispatch = dispatch_base(POLL)
    # Distinct local copies are selected by another call in the same family.
    # Both cleanups have matching object code. Check their edges too.
    cold = (edge(0x2a04070, 0x388), edge(0x2cb1eb0, 0x32b))
    drops = (edge(0x29e32d0, 0x175), edge(0x2c881e0, 0xd68))
    for pair, size, calls in [(cold, 58, (0x18, 0x21, 0x35)), (drops, 135, (0x46, 0x79, 0x82))]:
        require(pair[0] != pair[1] and all(prior.extent(a) == size for a in pair), "clone pair")
        for off in calls:
            same([(a, off) for a in pair])
    reader = same([(0x29e4c10, 0x9f), (0x2a0acc0, 0x58d)])
    args = {
        DECODE: {
            0x49: ("any_inner", archive),
            0x80: ("encoded_input", readers(0x262, 0x2ae)),
            0xa0: ("Display", readers(0x27c, 0x2c8)),
            0xac: (".Lanon.", template),
            0xf6: ("decode_stored", dispatch_base(DECODE)),
            0x109: ("std..io..error", readers(0x2fc, 0x345)),
            0x17c: ("rmp_serde..decode..Error", readers(0x35a, 0x3b5)),
        },
        POINT: {
            0x28: ("Prefix3key", same([(0x2698000, 0x86), (0x2698000, 0x9c)])),
            0x38: ("get_pinned", readers(0x13a, 0x138)),
            0x85: ("decode_stored", edge(0x2698000, 0x337)),
        },
        POLL: {
            0x21: (".rodata.", dispatch), 0x63: (".data.rel.ro.", label),
            0x6f: ("Display", fmt),
            0x7b: (".Lanon.", unique_in_rodata(b"\xc0\x13 BlockReader::block\0")),
            0x11c: (".rodata.", dispatch), 0x165: (".data.rel.ro.", task),
            0x16f: ("spawn_blocking", spawn), 0x190: ("JoinHandle", poll),
            0x257: ("join_error", same([(0x2a0acc0, 0x3bb), (0x2a225c0, 0x5e5)])),
            0x309: (".data.rel.ro.", point), 0x316: (".data.rel.ro.", point),
            0x323: (".data.rel.ro.", base), 0x332: (".data.rel.ro.", base),
            0x353: ("reader..BlockReader", reader), 0x393: ("async_reader..background", nested),
        },
    }
    for i, a in enumerate((DIAG, TWIN)):
        args[a] = {0x13: ("Display", fmt), 0x30: (".Lanon.", template),
                   0x38: ("diagnostic", cold[i]), 0xd1: ("JoinError", drops[i])}

    # Earlier serializer for the same two fields, and a separate map encoder.
    block, index = edge(0x5b57620, 0x34), edge(0x5b57620, 0x5d)
    require(read(block, 11) == b"blockNumber", "field data")
    encode = 0x4d6d890
    string = same([(encode, 0x8b), (encode, 0xfa)])
    uint = same([(encode, 0x1b5), (encode, 0x1fa)])
    args[LOOKUP] = {
        0x32: ("write_map_len", edge(encode, 0x33)), 0x61: ("write_array_len", edge(encode, 0x65)),
        0x7c: (".Lanon.", block), 0x89: ("write_str", string), 0x9d: ("write_uint", uint),
        0xb9: (".Lanon.", index), 0xc6: ("write_str", string), 0xda: ("write_uint", uint),
    }
    args[FORWARD] = {
        0x5a: ("send", edge(0x51fc3e0, 0x1bb)), 0xaa: ("insert", stores[0]),
        0xe4: ("resolve", edge(0x5601e50, 0x102d)), 0x114: ("insert", stores[1]),
        0x150: ("store", stores[2]), 0x171: ("cache", edge(0x5601e50, 0x38d4)),
        0x184: ("drop_in_place", event),
    }
    for a in ROUTES:
        owner, site = (0x51aefa0, 0x3b) if a == ROUTES[0] else (0x5b0de90, 0x30)
        writer = edge(owner, site)
        tree = edge(0x57c5cf0 if a == ROUTES[1] else 0x57c58d0, 0x40d)
        args[a] = {0x3c: ("DailyLiner", writer), 0x55: ("BTreeMap", tree),
                   0x70: ("DailyLiner", writer), 0x87: ("BTreeMap", tree)}
    # The separate inline constructor has the other copy of the literal.
    word_bytes = b"evm_block_and_receipts"
    ro = secs[".rodata"]
    buf = read(ro["address"], ro["size"])
    require(buf.count(word_bytes) == 2, "writer-name candidates")
    other = edge(0x51cf360, 0x1384)
    receipts = one(ro["address"]+i for i in (buf.index(word_bytes), buf.rindex(word_bytes))
                   if ro["address"]+i != other)
    args[GROUP] = {
        0x27: ("5route", None), 0x3c: ("5route", None), 0x59: (".Lanon.", receipts),
        0x10b: ("4_usize", ROUTES[1]), 0x118: ("8_usize", None),
        0x127: ("8_usize", None), 0x134: ("4_usize", ROUTES[1]),
    }
    return slots, args


def predict(a, raw, fields, slots, args):
    """No target bytes in this step. Residual fields stay zero."""
    left, result, placed = 0, [], bytearray(raw)
    for off, symbol, kind, addend in fields:
        require(left <= off <= len(raw)-4 and raw[off:off+4] == bytes(4)
                and addend == (12 if (a, off) == (POLL, 0x11c) else -4), "field boundary/addend")
        left = off+4
        if kind == 9:
            target = one(v for key, v in slots.items() if key in symbol)
        elif symbol == "_Unwind_Resume":
            require(kind == 4, "PLT32")
            target = RESUME
        else:
            token, target = args[a][off]
            require(token in symbol and kind in (2, 4), f"{a:#x}+{off:#x} {symbol} != {token}")
        if target is not None:
            struct.pack_into("<i", placed, off, target+addend-a-off)
        result.append(dict(offset=off, symbol=symbol, type=kind, addend=addend, base=target))
    return bytes(placed), result

