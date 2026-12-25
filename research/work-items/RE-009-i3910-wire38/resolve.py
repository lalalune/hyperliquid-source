"""Resolve Rust symbols and section-local constants from independent witnesses."""
from bisect import bisect_right
from collections import defaultdict
import struct

import numpy as np

from pair import A, B, N, ROLES, only, places, rels, require, sha, witness
from action_wire_usd_send_digest_115 import keccak256

ADMIT = 0x41d5d90
SLOTS = [0, *range(24, 376, 8)]


def words(t, candidates):
    """An over-approximation of references. Include unaligned and non-instruction words."""
    sec = only(s for s in t.sections if s["name"] == ".text")
    start = sec["address"]
    fdes = sorted(t.fdes)
    refs = defaultdict(list)
    for off in range(0, sec["size"]-3, 1 << 20):
        pos = start+off
        q = sec["offset"]+off
        end = min(q+(1 << 20)+3, sec["offset"]+sec["size"])
        data = np.ndarray(shape=(end-q-3,), buffer=t.data, dtype="<i4", offset=q, strides=(1,))
        addr = data+np.arange(pos+4, pos+4+len(data), dtype=np.int32)
        for i in np.flatnonzero(np.isin(addr, np.array(candidates, dtype=np.int32), kind="sort")):
            va, dest = pos+int(i), int(addr[i])
            if any(va < a+n and va+4 > a for a, n in N.items()):
                continue
            j = bisect_right(fdes, va)-1
            a = fdes[j] if j >= 0 and va < t.fdes[fdes[j]]["end"] else 0
            refs[dest].append([a, va-a])
    return refs


def owned_hash(t, pool, tx):
    # Independent constraints. The adjacent wrapper is reached through the tx trie.
    tx_helper = places(t, tx)[810]
    borrowed = places(t, tx_helper)[186]
    require(len(t.body(borrowed)) == 339, "borrowed wrapper")
    common = list(places(t, borrowed).values())
    compatible = [a for a in pool if list(places(t, a).values())[:len(common)] == common]
    require(len(common) == 7 and len(compatible) == 6, "shared hash implementation")
    # Code sections may be repeated. Look for an otherwise unreferenced instance,
    # counting even unaligned rel32 lookalikes against the candidate.
    refs = words(t, compatible)
    incoming = {a: [slot for slot, v in t.relative.items() if v == a] for a in compatible}
    unclaimed = only(a for a in compatible if not refs[a] and not incoming[a])
    following = (borrowed+len(t.body(borrowed))+15) & ~15
    require(unclaimed == following, "liveness and sibling order disagree")
    calls = {}
    for a in compatible:
        edges = []
        for site, off in refs[a]:
            if site and t.read(site+off-1, 1) == b"\xe8":
                insn = t.external(site).get(off)
                if insn is not None and insn[0].mnemonic == "call" and insn[1] == a:
                    edges.append([site, off])
        require(bool(edges) == (a != unclaimed), "competing hash calls")
        calls[hex(a)] = dict(rel32=refs[a], relative=incoming[a], calls=edges)
    t.proof["hash_selection"] = dict(transaction_trie=tx_helper, sibling=borrowed,
                                     shared_operands=common, rivals=calls,
                                     following=following, no_outside_reference=unclaimed)
    return unclaimed


def conversion(t, m, peers, imported):
    tx = only(peers["transaction_root"])
    admission = places(t, ADMIT)
    require(t.relative[admission[23]] == A and admission[160] == B and admission[184] == tx,
            "admission dispatch")
    # Reverse conversion owns calls to the same local Rust symbols. Use the common
    # object symbol, not ordinals of similar-looking target functions.
    forward = only(peers["to_wire"])
    collect = only(peers["collect"])
    symbols = {}
    def observe(role, address):
        require(address in peers[role], "wrong " + role)
        obj = m[role]
        require(symbols.setdefault(obj["symbol"], address) == address, role + " definition")
        for off, name, kind, add in obj["fields"]:
            dest = places(t, address)[off]
            require(add == -4 and symbols.setdefault(name, dest) == dest, role + " call")
    observe("to_wire", forward)
    observe("collect", collect)
    for role in ("drop_block", "drop_body", "drop_headers", "drop_withdrawals", "initialize"):
        observe(role, symbols[m[role]["symbol"]])
    initialize = symbols[m["initialize"]["symbol"]]
    table = places(t, initialize)[51]
    for role, off in (("shim", 24), ("closure", 32)):
        observe(role, t.relative[table+off])
    h = admission[89]
    require(places(t, t.relative[table+24])[27] == places(t, t.relative[table+32])[26] == h,
            "initializer and admission hash disagree")
    require(symbols["memcpy"] == imported["memcpy"] and
            symbols["_Unwind_Resume"] == imported["resume"], "imports")
    require({sym for _, sym, _, _ in m["from_wire"]["fields"]} <= symbols.keys(), "unbound Rust symbol")
    t.proof["conversion"] = dict(inverse=forward, collect=collect, converter=places(t, collect)[229],
                                 initializer=initialize, table=table, header_hash=t.relative[h],
                                 admission={hex(off): dest for off, dest in admission.items()},
                                 selected={k: symbols[m[k]["symbol"]] for k in peers if k in m})
    return symbols, t.relative[h]


def locations(t):
    data = only(s for s in t.sections if s["name"] == ".data.rel.ro")
    ro = only(s for s in t.sections if s["name"] == ".rodata")
    blob = t.read(ro["address"], ro["size"])
    paths = {b"alloy-consensus/src/block/header.rs": [], b"alloy-rlp/src/encode.rs": []}
    for slot, addr in t.relative.items():
        if not data["address"] <= slot <= data["address"]+data["size"]-24:
            continue
        start = addr-ro["address"]
        if not 0 <= start < len(blob):
            continue
        length, line, col = struct.unpack("<QII", t.read(slot+8, 16))
        end = start+length
        if end > len(blob):
            continue
        for suffix in paths:
            if length >= len(suffix) and blob[end-len(suffix):end] == suffix:
                paths[suffix].append([slot, line, col])
    return list(paths.values()), blob, ro["address"]


def constants(t, payload, receipts):
    (header, encoder), ro, base = locations(t)
    require(len(header) == len(encoder) == 12, "Location inventory")
    # Every payload addition already has its own panic site. Exclude those from
    # the candidates for the separate final addition of the list header length.
    occupied = set(places(t, payload).values())
    h = only(slot for slot, _, col in header if slot not in occupied and col == 9)
    require(sum(s in occupied for s, _, _ in header) == 11, "payload location use")
    # Receipt RLP in the same writer family uses both list helpers. Only its
    # accumulation (indented inside the loop) has column nine.
    seen = set(places(t, receipts).values())
    e = only(slot for slot, _, col in encoder if slot in seen and col == 9)
    require(only(slot for slot, _, col in encoder if slot in seen and col == 5)+24 == e,
            "adjacent list_length and rlp_list_header sites")
    empty = keccak256(b"\xc0")
    require(ro.count(empty) == 1, "empty ommers root")
    root = base+ro.index(empty)
    t.proof["constants"] = dict(header_locations=header, encoding_locations=encoder,
                                 header_length=h, accumulation=e, empty_hash=empty.hex(), empty=root)
    return h, e, root


def ommers(t, m, peers, symbols, header_hash):
    tx, receipts = (only(peers[k]) for k in ("transaction_root", "receipt_root"))
    table = places(t, tx)[551]
    require(places(t, receipts)[2313] == table and t.read(table+8, 16) == struct.pack("<QQ", 24, 8),
            "transaction and receipt writers")
    methods = {j: t.relative[table+j] for j in SLOTS}
    reserve_sites = {a: [d for d in places(t, a).values() if d in t.fdes]
                     for a in sorted(set(methods.values()))}
    reserve = only({d for targets in reserve_sites.values() for d in targets})
    require(len(reserve_sites) == 22 and sum(bool(v) for v in reserve_sites.values()) == 18 and
            len(t.body(reserve)) == 142, "writer method and reserve evidence")
    encoder = only(peers["encoder"])
    payload = only(peers["payload"])
    encode_slot = t.got(encoder)
    require(places(t, header_hash)[64] == encode_slot and places(t, encoder)[24] == payload,
            "header hash to RLP")
    panic = only({dest for dest in places(t, payload).values()
                  if dest in t.relative and t.section(dest)["name"] == ".got"})
    require(len(t.body(t.relative[panic])) == 25, "overflow helper")
    h, e, root = constants(t, payload, receipts)
    owned = owned_hash(t, peers["owned_hash"], tx)
    t.proof["writer"] = dict(table=table, methods=methods, reserve_sites=reserve_sites,
                             header_encoder=encoder, payload=payload, overflow=panic)
    bindings = {84: payload, 172: reserve, 210: root, 221: root, 268: reserve,
                370: table, 382: encode_slot, 456: owned, 501: reserve,
                518: h, 524: panic, 533: e, 539: panic}
    for off, name, kind, add in m["ommers"]["fields"]:
        if off in bindings:
            require(symbols.setdefault(name, bindings[off]) == bindings[off], "duplicate constant")
        require(name in symbols and add == (12 if off == 210 else -4), "ommers field")


def plan(t, model):
    peers = {}
    for role, obj in {**model, **model["peers"]}.items():
        if role not in (*ROLES.values(), "peers"):
            peers[role] = t.matches(role, bytes.fromhex(obj["body"]), rels(obj))
    imported = witness.imports(t)
    symbols, header_hash = conversion(t, model, peers, imported)
    ommers(t, model, peers, symbols, header_hash)
    return symbols, peers


def link(a, obj, symbols):
    out = bytearray.fromhex(obj["body"])
    for off, sym, _, add in obj["fields"]:
        require(out[off:off+4] == bytes(4), "nonzero compiler field")
        struct.pack_into("<i", out, off, symbols[sym]+add-a-off)
    return bytes(out)
