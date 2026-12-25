"""Disjoint callers, compiler helper matches and literal brackets for Display and Debug."""
from bisect import bisect_left, bisect_right
import struct

from model41 import digest, only, require, same, shape


def display(v, row):
    result, proof = {}, {}
    # The two io callers pass an extra reference level and two distinct IO diagnostics.
    for off, what in ((0x2a, b"marker"), (0x12c, b"data")):
        p = v.memory_operand(0x5c3ee30, off+19)
        message = b"IO error while reading "+what+b": "
        same(v.read(p, len(message)+3), bytes([len(message)])+message+b"\xc0\x00", "decoder argument")
    same(v.read(v.memory_operand(0x23702c0, 0x85), 5), b"\xc0\x01/\xc0\x00")
    for tag, incoming in [
        ("string", [(0x23702c0, 0x63)]),
        ("io", [(0x5c3ee30, 0x2a), (0x5c3ee30, 0x12c)]),
    ]:
        start = only(v.memory_operand(a, off) for a, off in incoming)
        method = row["methods"][tag]
        require(start in v.held and v.extents[start] == method["size"], "Display incoming")
        child = method["callee"]
        raw = bytes.fromhex(child["body"])
        same((len(raw), digest(raw)), (child["size"], child["sha256"]))
        require(all(raw[i:i+4] == bytes(4) for i in child["fields"]), "callee masks")
        target = only(v.code(child))
        slot = only(v.got[target])
        same(v.dynamic[slot], target, "GOT RELATIVE")
        peers = v.code(shape(method))
        slots = {v.edge(a, method["field"]["offset"], b"\xff\x25") for a in peers}
        if tag == "string":
            same(only(slots), slot)
        result[start] = method, slot, tag+".display"
        proof[hex(start)] = dict(tag=tag, callers=[[hex(a), hex(o)] for a, o in incoming],
                                 helper=hex(target), size=child["size"], slot=hex(slot),
                                 wrapper_peers=len(peers), peer_slots=list(map(hex, sorted(slots))))
    return result, proof


def panic_tables(v, error_tables):
    sites = {}
    for owner, off in [(0x38dcca0, 0x2f7), (0x4e33ef0, 0x2a3),
                       (0x57c42d0, 0xdb), (0x57c4420, 0x150), (0x57e8870, 0xae)]:
        table = v.edge(owner, off, b"\x48\x8d\x0d")
        message = v.edge(owner, off-7, b"\x48\x8d\x3d")
        location = v.edge(owner, off+7, b"\x4c\x8d\x05")
        if owner == 0x38dcca0:
            text = b"called `Result::unwrap()` on an `Err` value"
            path, at = b"ruint/src/support/serde.rs", (48, 10)
        else:
            text = b"a Display implementation returned an error unexpectedly"
            path, at = b"alloc/src/string.rs", (2916, 14)
        same(v.read(message, len(text)), text, "panic message")
        same(v.read(owner+off+16, 5), b"\xbe"+struct.pack("<I", len(text)))
        require(v.read(v.dynamic[location], v.word(location+8)).endswith(path), "location path")
        same(struct.unpack("<II", v.read(location+16, 8)), at, "panic location")
        same(v.read(table, 24), struct.pack("<QQQ", 0, 0, 1), "ZST Debug")
        require(table not in v.dynamic, "no drop method")
        start = v.dynamic[table+24]
        require(start in v.held and v.extents[start] == 25, "Debug incoming")
        sites.setdefault(start, []).append(dict(owner=hex(owner), offset=hex(off), table=hex(table),
                                               path=path.decode(), line=at[0], column=at[1]))
    same(len(sites), 3)
    table = only(int(rec["inner"], 16) for rec in error_tables["typed"].values()
                 if rec["tag"] == "format" and v.dynamic[int(rec["inner"], 16)+24] in sites)
    same(table, v.memory_operand(0x4ecdc90, 7))
    return sites, table


def lea_and_length(v, a, offset):
    pc = a+offset
    p = v.edge(a, offset, b"\x48\x8d\x35")
    instructions = {x: (n, op) for x, n, op, arg in v.decode(a)}
    same(instructions[pc-3], (7, "lea"))
    same(instructions[pc+4], (5, "mov"))
    same(v.read(pc+4, 1), b"\xba")
    n = struct.unpack("<I", v.read(pc+5, 4))[0]
    return p, v.read(p, n)


def exclusions(v, word):
    # Find independently used names ending in this word. Scan all disjoint text, then
    # accept only RSI / EDX pointer-length pairs decoded on an instruction boundary.
    s = v.secs[".text"]
    lo, end = s["offset"], s["offset"]+s["size"]
    p, starts = lo-1, sorted(v.extents)
    suffixes = {}
    candidates = set(v.occurrences(word))
    while True:
        p = v.data.find(b"\x48\x8d\x35", p+1, end)
        if p == -1:
            break
        if p+12 > end or v.data[p+7] != 0xba:
            continue
        disp, _, n = struct.unpack_from("<iBI", v.data, p+3)
        pc = p+s["address"]-lo
        suffix = pc+7+disp+n-len(word)
        if not (len(word) < n <= 64 and suffix in candidates):
            continue
        a = starts[bisect_right(starts, pc)-1]
        if a in v.held or pc+12 > a+v.extents[a]:
            continue
        at, raw = lea_and_length(v, a, pc+3-a)
        if not raw.isascii() or not raw.isalnum():
            continue
        same(at+len(raw)-len(word), suffix)
        suffixes.setdefault(suffix, []).append(dict(owner=hex(a), field=hex(pc+3-a),
                                                   literal=hex(at), text=raw.decode()))
    # A second encoding indexes a pair of arrays by one scaled discriminant.
    for a, off in ((0x4350760, 17), (0x43cafa0, 14), (0x5673000, 14)):
        same(v.read(a+off-6, 3), b"\xc1\xe0\x03")
        sizes = v.edge(a, off, b"\x48\x8d\x0d")
        pointers = v.edge(a, off+11, b"\x48\x8d\x0d")
        same(v.read(a+off+4, 4), b"\x48\x8b\x14\x08")
        same(v.read(a+off+15, 4), b"\x48\x8b\x04\x08")
        for i, expected in enumerate((b"OverflowPayment", b"PrecompileError", b"NonceOverflow"), 47):
            address, length = v.dynamic[pointers+8*i], v.word(sizes+8*i)
            same(v.read(address, length), expected, "indexed diagnostic")
            if expected.endswith(word):
                suffixes.setdefault(address+length-len(word), []).append(
                    dict(owner=hex(a), sizes=hex(sizes), pointers=hex(pointers), index=i,
                         literal=hex(address), text=expected.decode()))
    return suffixes


def bracket(peers, start, candidates, suffixes):
    i = bisect_left(peers, (start,))
    require(0 < i < len(peers), "unbracketed literal")
    left, right = peers[i-1:i+1]
    require(left[0] < start < right[0], "bracket order")
    interval = [x for x in candidates if left[1] < x < right[1]]
    result = only(set(interval)-set(suffixes))
    return result, dict(neighbors=[list(map(hex, pair)) for pair in (left, right)],
                        options=list(map(hex, interval)),
                        excluded={hex(x): suffixes[x] for x in interval if x != result})


def debug(v, row, errors):
    sites, table = panic_tables(v, errors)
    model = row["groups"]["format"]["inner"]["debug"]
    word = bytes.fromhex(model["literal"])
    same(word, b"Error")
    cousins = v.code(shape(model))
    peers = [(a, v.memory_operand(a, model["field"]["offset"])) for a in cousins]
    peers = [(a, p) for a, p in peers if v.read(p, len(word)) == word]
    require(len(peers) >= 3 and all(p < q for (_, p), (_, q) in zip(peers, peers[1:])),
            "literal order violated")
    candidates = v.occurrences(word)
    suffixes = exclusions(v, word)
    require(not ({p for a, p in peers} & suffixes.keys()), "peer points inside longer name")
    results, proof = {}, {}
    for start in sorted(sites):
        p, info = bracket(peers, start, candidates, suffixes)
        info["incoming"] = sites[start]
        if start == 0x430b290:
            same(lea_and_length(v, 0x430b5c0, 0x59), (p+len(word), b"Success"))
            info["adjacent"] = "Success from 0x430b5c0+0x59"
        elif start == v.dynamic[table+24]:
            x, before = lea_and_length(v, 0x4e18390, 0x23)
            y, after = lea_and_length(v, 0x4e18810, 0x17)
            same((x+len(before), y), (p, p+len(word)))
            info["adjacent"] = "0x4e18390+0x23 through 0x4e18810+0x17"
        else:
            adjacent = v.dynamic[only(int(s["table"], 16) for s in sites[start])+56]
            same(lea_and_length(v, adjacent, 0x17), (p, word))
            info["adjacent"] = hex(adjacent)+"+0x17"
        results[start] = model, p, "format.debug"
        proof[hex(start)] = info
    return results, dict(inner_trait=hex(table), raw_occurrences=len(candidates), same_shape=len(cousins),
                         peers=[[hex(a), hex(p)] for a, p in peers], brackets=proof)


def predict(v, row, errors):
    methods, display_proof = display(v, row)
    debug_methods, debug_proof = debug(v, row, errors)
    return {**methods, **debug_methods}, dict(display=display_proof, debug=debug_proof)
