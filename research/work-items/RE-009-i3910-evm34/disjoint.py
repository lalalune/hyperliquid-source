"""Use alternate visitors, writers and table consumers. No reads of outgoing target fields."""
import json
import struct
from pathlib import Path
from compiler import only, require, sha, witness

VISIT, COMMIT, JSON, ACCOUNT = 0x22dc350, 0x38c3240, 0x38c3aa0, 0x38c3e70
HIDDEN = {VISIT: 203, COMMIT: 2129, JSON: 974, ACCOUNT: 631}
EMPTY = bytes.fromhex("c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470")


class Four(witness.Blind):
    def __init__(self):
        super().__init__()
        self.other = {}
        data = bytearray(self.data)
        for start, n in HIDDEN.items():
            require(self.fdes[start]["end"] == start + n, "subject FDE")
            if start == COMMIT:
                continue
            self.lengths[n].remove(start)
            sec = self.section(start)
            pos = sec["offset"] + start - sec["address"]
            self.other[pos] = bytes(data[pos:pos+n])
            data[pos:pos+n] = b"\xcc" * n
        self.data = bytes(data)
        for start in HIDDEN:
            try:
                self.body(start)
            except ValueError as exc:
                require(str(exc) == "withheld function", "wrong exclusion failure")
            else:
                raise ValueError("subject read before placement")

    def read(self, addr, size):
        if self.sealed:
            require(all(addr >= a+n or addr+size <= a for a, n in HIDDEN.items()), "withheld function")
        return super().read(addr, size)

    def unseal(self):
        data = bytearray(self.data)
        for pos, original in self.other.items():
            data[pos:pos+len(original)] = original
        self.data = bytes(data)
        super().unseal()


def body(x):
    start, n = x["offset"], x["length"]
    raw = Path(x["path"]).read_bytes()[start:start+n]
    require(len(raw) == n and sha(raw) == x["sha256"], "source span")
    return raw


def absolute_sites(t, data):
    evidence, tables = {}, {}
    for a, x in data.items():
        if a in HIDDEN:
            continue
        raw, rels = body(x), x["relocations"]
        matched = witness.compare(raw, t.body(a), rels)
        require(matched["relocation_qualified"], "disjoint compiler mismatch")
        fields = t.external(a)
        require({r["offset"] for r in rels} == set(fields), "disjoint field geometry")
        tables[a] = fields
        evidence[hex(a)] = dict(length=len(raw), target=sha(t.body(a)), source=sha(raw),
                                field_count=len(fields))
    return evidence, tables


def string_at(t, va):
    count = int.from_bytes(t.read(va+8, 8), "little")
    require(0 < count < 1000, "slice size")
    return t.read(t.relative[va], count)


def witnesses(t, data, sites, evidence, sources):
    """Resolve repeated witness shapes through *unique* other full templates.

    Two pairs remain interchangeable. Every used field must agree across each pair.
    """
    pools = {a: t.matches(hex(a), body(data[a]), data[a]["relocations"]) for a in sites}
    gates = {
        # which field / unique full-function anchor / field there / adjustment
        0x22dc290: (0x83, 0x22dc0f0, 0x129, 0),
        0x22dc420: (0x24, 0x22dc0f0, 0x129, 80),
        0x22eb9a0: (0x15, 0x22dc0f0, 0x129, 80),
        0x38cb230: (0x3a6, 0x38c2230, 0x334, 0),
        0x38c6a20: (0x32b, 0x38c2230, 0x334, 0),
        0x38d1250: (0x8c0, 0x38c2230, 0x334, 0),
        0x38c1040: (0x34, 0x434af20, 0x35, 0),
        0x38c6d60: (0x34, 0x434af20, 0x35, 0),
    }
    require({a for a in sites if len(pools[a]) > 1} == set(gates), "repeated witness set")
    for a, pool in pools.items():
        item = evidence[hex(a)]
        item["matches"] = list(map(hex, pool))
        require(a in pool, "witness missing")
        if a not in gates:
            continue
        off, anchor, field, delta = gates[a]
        require(pools[anchor] == [anchor], "anchor ambiguity")
        operand = sites[anchor][field][1] + delta
        peers = {v: t.external(v) for v in pool}
        eligible = [v for v in pool if peers[v][off][1] == operand]
        require(a in eligible and len(eligible) == (2 if a in (0x38d1250, 0x38c6d60) else 1),
                "witness placement")
        used = sorted({int(p["field"], 16) for points in sources.values()
                       for p in points if int(p["start"], 16) == a})
        require(used and all(peers[v][o][1] == sites[a][o][1] for v in eligible for o in used),
                "disagreement across remaining witnesses")
        item["gate"] = dict(field=hex(off), anchor=hex(anchor), anchor_field=hex(field),
                            adjustment=delta, value=hex(operand), eligible=list(map(hex, eligible)),
                            same_operands=list(map(hex, used)))


def derive(t, data):
    evidence, sites = absolute_sites(t, data)
    sources = {}

    def same(role, *pairs):
        rows = []
        for va, field in pairs:
            i, value = sites[va][field]
            rows.append(dict(start=hex(va), field=hex(field), pc=hex(i.address),
                             instruction=f"{i.mnemonic} {i.op_str}", value=hex(value)))
        sources[role] = rows
        return int(only({x["value"] for x in rows}), 16)

    def references(va, symbol):
        pairs = [(va, r["offset"]) for r in data[va]["relocations"] if symbol in r["symbol"]]
        require(len(pairs) > 0, "missing source method " + symbol)
        return pairs

    imports = witness.imports(t)
    # The sibling string and byte visitors agree for the longer enum.
    # Apply their shared error/allocator ABI to the one-case visitor.
    tx = same("tx variant table", (0x22dc290, 0x83), (0x22dc0f0, 0x129))
    require([string_at(t, tx+16*j) for j in range(5)] ==
            [b"Legacy", b"Eip2930", b"Eip1559", b"Eip4844", b"Eip7702"], "sibling enum")
    variant = same("Reth115", (0x22dc420, 0x24), (0x22eb9a0, 0x15))
    require(string_at(t, variant) == b"Reth115" and tx+80 == variant, "Reth115 table")
    unknown = same("unknown_variant", (0x22dc290, 0x91), (0x22dc420, 0x32),
                   *references(0x22dc0f0, "unknown_variant"))
    lossy = same("from_utf8_lossy", *references(0x22dc0f0, "from_utf8_lossy"))
    dealloc = same("sdallocx", *references(0x22dc0f0, "_rjem_sdallocx"),
                   *references(0x38c2a40, "_rjem_sdallocx"))
    require(same("resume", *references(0x22dc0f0, "_Unwind_Resume")) == imports["resume"],
            "unwind PLT")
    require(all(t.relative[v] in t.fdes for v in (lossy, dealloc)), "visitor GOT referents")
    visit = {0x52: lossy, 0x68: variant, 0x7b: unknown, 0xa4: dealloc, 0xbf: dealloc, 0xc7: imports["resume"]}

    # HyperEvm writes the same marker inside MessagePack. Check the alternate
    # literal pairing before using its address in the empty pretty JSON variant.
    kind = same("EvmDbSerde", (0x434af20, 0x126))
    name = same("NoEvmDb", (0x434af20, 0x12d))
    require(t.read(kind, 10) == b"EvmDbSerde" and t.read(name, 7) == b"NoEvmDb", "marker names")
    reserve = same("reserve", *references(0x38cb230, "do_reserve_and_handle"),
                   (0x38c2230, 0x22d), (0x38c2230, 0x324), (0x38c6a20, 0x2af), (0x38dd130, 0x44f))
    escape = same("escape", *references(0x38cb230, "format_escaped_str_contents"),
                  (0x38d1250, 0x165), (0x38d1250, 0x295))
    loc = same("overflow location", (0x38cb230, 0x3a6), (0x38c2230, 0x334),
               (0x38c6a20, 0x32b), (0x38d1250, 0x8c0))
    panic = same("overflow handler", (0x38cb230, 0x3ac), (0x38c2230, 0x33a),
                 (0x38c6a20, 0x331), (0x38d1250, 0x8c6))
    require(string_at(t, loc).endswith(b"/serde_json/src/ser.rs")
            and struct.unpack("<II", t.read(loc+16, 8)) == (2022, 9), "Location coordinates")
    require((len(t.body(reserve)), len(t.body(escape))) == (142, 552), "JSON helpers")
    marker = {o: reserve for _, o in references(JSON, "do_reserve_and_handle")}
    marker.update({0x82: imports["memcpy"], 0x1d7: imports["memcpy"], 0xfe: name, 0x10b: escape,
                   0x3c4: loc, 0x3ca: panic})

    # Use the original unplaced JSON journal, never the later journal placement
    # which used the held-out account writer. Require independent corroboration.
    hi = same("empty second half", (0x38dd130, 0x168), (0x38c2a40, 0x5e), (0x38c2a40, 0x297))
    lo = same("empty first half", (0x38dd130, 0x176), (0x38c2a40, 0x66), (0x38c2a40, 0x29f))
    whole = same("non-mergeable empty", (0x38c2a40, 0x113))
    require(t.read(lo, 16) + t.read(hi, 16) == t.read(whole, 32) == EMPTY
            and len({hi, lo, whole, whole+16}) == 4, "distinct empty hash constants")
    balance = same("balance key", (0x38dd130, 0x222), (0x38d1250, 0x37c))
    nonce = same("nonce key", (0x38dd130, 0x294), (0x38c6a20, 0x175), (0x38c6d60, 0x133))
    code = same("code key", (0x38dd130, 0x34a), (0x38d1250, 0x3a8))
    require(b"".join(t.read(x, 1) for x in (balance, nonce, code)) == b"bnc", "account key order")
    count_map = same("map length", (0x38c1040, 0x34), (0x38c6d60, 0x34),
                     (0x434af20, 0x35), (0x434af20, 0xad))
    count_array = same("array length", (0x38c1040, 0x66), (0x38c6d60, 0x6a),
                       (0x434af20, 0x68), (0x434af20, 0xf3), *references(0x412be10, "write_array_len"))
    key = same("write_str", (0x38c1040, 0x8c), (0x38c1040, 0xd1), (0x38c6d60, 0x90),
               (0x38c6d60, 0xfc), *references(0x434af20, "3key17h"))
    uint = same("write_uint", (0x38c1040, 0xa7), (0x38c6d60, 0x116), (0x38c6d60, 0x1b0))
    big = same("U256", (0x38c1040, 0x178))
    # Two U256 / fixed byte pairs occur in the hash collector. Only one has the
    # U256 writer used by this serializer family.
    fields = data[0x412be10]["relocations"]
    pairs = [(r["offset"], s["offset"]) for r, s in zip(fields, fields[1:])
             if "ruint7support5serde" in r["symbol"] and "alloy_primitives4bits5serde" in s["symbol"]]
    require(len(pairs) == 2, "paired writer arms")
    first, second = only(p for p in pairs if sites[0x412be10][p[0]][1] == big)
    same("U256 pair", (0x38c1040, 0x178), (0x412be10, first))
    fixed = same("fixed32", (0x412be10, second))
    require(fixed in sites and uint in sites and (len(t.body(fixed)), len(t.body(uint))) == (285, 626),
            "independent compiled helper extents")
    account = {0x67: hi, 0x6f: lo, 0x95: count_map, 0xbf: count_array,
               0x104: balance, 0x111: key, 0x129: big, 0x14a: nonce, 0x157: key, 0x16f: uint,
               0x1f5: code, 0x202: key, 0x216: fixed}
    alternatives = {"other_pair": [sites[0x412be10][o][1] for o in only(p for p in pairs if p[0] != first)],
                    "whole": whole}
    witnesses(t, data, sites, evidence, sources)
    return {VISIT: visit, JSON: marker, ACCOUNT: account}, dict(
        witnesses=evidence, references=sources, imports=t.proof["imports"], alternatives=alternatives)
