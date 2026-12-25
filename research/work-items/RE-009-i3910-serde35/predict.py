"""Derive link bindings from fresh compiler output and a blinded image.

Only the three pre-existing addresses and lengths are placement inputs.
No prior candidate, comparison, target-body digest or original ELF path
is provided to this search.
"""
from collections import defaultdict
from functools import cache
from struct import iter_unpack, pack_into, unpack_from

from capture import check, frame, sha


def unique(values, group):
    values = set(values)
    check(len(values) == 1, f"{group} has {len(values)} candidates")
    return next(iter(values))


def raw(row):
    return bytes.fromhex(row["raw"])


def delta(body, a, offset):
    return a + offset + 4 + unpack_from("<i", body, offset)[0]


def link(fn, address, bindings):
    data, plan, used = bytearray(raw(fn)), [], set()
    for k, kind, add, sym in fn["fields"]:
        field = set(range(k, k+4))
        check(0 <= k <= len(data)-4 and not used.intersection(field)
              and kind in (2, 4, 9) and add == -4 and data[k:k+4] == bytes(4), "ET_REL field")
        used.update(field)
        target = bindings[sym]
        value = target + add - (address + k)
        pack_into("<i", data, k, value)
        plan.append(dict(offset=k, kind=kind, addend=add, symbol=sym,
                         displacement=value, destination=hex(target)))
    return bytes(data), plan


class Search:
    def __init__(self, elf, obj, roots):
        self.image = elf
        self.fn = obj["functions"]
        self.constants = obj["constants"]
        self.addresses = roots
        self.length = defaultdict(list)
        for a, f in elf.fdes.items():
            self.length[f["end"]-a].append(a)
        self.ro, self.blob = self.section(".rodata")
        self.got, data = self.section(".got")
        self.got_end = self.got + len(data)
        self.rel = {}
        for slot, info, target in iter_unpack("<QQq", self.section(".rela.dyn")[1]):
            if info == 8 and self.got <= slot <= self.got_end - 8:
                check(slot % 8 == 0 and slot not in self.rel, "unique GOT RELATIVE")
                self.rel[slot] = target
        self.symbol = {k: v["symbol"] for k, v in self.fn.items()}
        self.by_name = {sym: k for k, sym in self.symbol.items()}
        check(len(self.symbol) == len(self.by_name), "separate compiler symbols")
        self.matches = cache(self._matches)
        self.audit = {}
        self.reached = {}
        self.bindings = {}
        self.proof = defaultdict(list)

    def section(self, name):
        sec = self.image.secs[name]
        p = sec["offset"]
        return sec["address"], self.image.data[p:p+sec["size"]]

    def _matches(self, key):
        obj = self.fn[key]
        code = raw(obj)
        matches = []
        for a in sorted(self.length[len(code)]):
            peer = bytearray(self.image.body(a, len(code)))
            for k, kind, add, _ in obj["fields"]:
                check(code[k:k+4] == bytes(4) and kind in (2, 4, 9) and add == -4, "peer relocation")
                peer[k:k+4] = bytes(4)
            if peer == code and frame(self.image.frame(a)) == obj["unwind"]:
                matches.append(a)
        self.audit[key] = list(map(hex, matches))
        return matches

    def field(self, key, a, k):
        check(a in self.matches(key), "only disjoint matching peer operands")
        row = self.fn[key]
        check(k in [v[0] for v in row["fields"]], "compiler field offset")
        return delta(self.image.body(a, len(raw(row))), a, k)

    def edges(self, key, a, role):
        return [self.field(key, a, off) for off, _, _, sym in self.fn[key]["fields"]
                if sym == self.symbol[role]]

    def choose(self, key, constraints, name=None):
        tested = self.matches(key)
        acceptable = [a for a in tested if all(
            self.edges(key, a, symbol) and set(self.edges(key, a, symbol)) == {value}
            for symbol, value in constraints.items())]
        a = unique(acceptable, name or key)
        self.reached[key] = a
        return a

    def observe(self, symbol, address, why):
        if symbol in self.bindings:
            check(self.bindings[symbol] == address, "disagreement for " + symbol)
        self.bindings[symbol] = address
        self.proof[symbol].append(why)

    def follow(self, key, a):
        """Propagate every compiler field from one disjoint matched function."""
        check(a in self.matches(key), f"missing full peer {key}")
        self.reached[key] = a
        self.observe(self.symbol[key], a, dict(peer_function=key))
        for off, _, _, sym in self.fn[key]["fields"]:
            value = self.field(key, a, off)
            # Imported GOT fields are linked to a slot, not its pointee.
            self.observe(sym, value, dict(origin=hex(a), role=key, offset=off))

    def direct(self, key, parent, a):
        addr = unique(self.edges(parent, a, key), key)
        self.follow(key, addr)
        return addr

    def literal(self, key):
        literal = raw(self.constants[key])
        first = self.blob.find(literal)
        check(first >= 0 and self.blob.find(literal, first+1) < 0, "unique " + key + " literal")
        return self.ro + first

    def slot(self, key, addr):
        check(addr in self.matches(key), key + " callee template")
        return unique((slot for slot, to in self.rel.items() if to == addr), key + " GOT")

    def switch(self, start, key):
        c = self.constants[key]
        cells = c["signed_cells"]
        check(len(cells) == 21 and all(k == 4*i and kind == 2 for i, (k, kind, _) in enumerate(cells)),
              "signed PC32 switch")
        # The first compiler local label fixes one candidate condition
        # per aligned read-only word. Check all 21 PC-relative expressions.
        expected = start + cells[0][2]
        positions = []
        for k in range(0, len(self.blob)-83, 4):
            base = self.ro + k
            if unpack_from("<i", self.blob, k)[0] + base != expected:
                continue
            if all(unpack_from("<i", self.blob, k+at)[0] + base + at == start + add
                   for at, _, add in cells):
                positions.append(base)
        address = unique(positions, key + " table")
        self.observe(c["symbol"], address, dict(compiler_cells=21, label_basis=hex(start)))
        return dict(address=hex(address), targets=[hex(start+add-at) for at, _, add in cells],
                    sha256=sha(self.blob[address-self.ro:address-self.ro+84]))

    def unwind_import(self):
        dyn = list(self.image._symtab(".dynsym", ".dynstr"))
        addr = self.bindings["_Unwind_Resume"]
        slot = unique((a for a, j, add in iter_unpack("<QQq", self.section(".rela.plt")[1])
                       if j & 0xffffffff == 7 and add == 0 and dyn[j >> 32][0] == "_Unwind_Resume"),
                      "unwinder JUMP_SLOT")
        base, code = self.section(".plt")
        i = addr-base
        check(0 <= i <= len(code)-6 and code[i:i+2] == b"\xff\x25" and
              addr + 6 + unpack_from("<i", code, i+2)[0] == slot, "unwinder stub")
        return dict(stub=hex(addr), jump_slot=hex(slot))

    def run(self):
        r = self.addresses
        for key, addr in r.items():
            check(addr not in self.image.fdes, "unblinded root")
            self.observe(self.symbol[key], addr, dict(given_start=key))
        # CGU 00: MapDeserializer::<E>::end jointly references the length
        # and drop roots. Its iterator in unit 09 uses another local copy
        # of Content drop, with exactly the recursive symbols shared
        # between that copy and the held-out unit 00 function.
        end = self.choose("map", {"length": r["length"], "drop": r["drop"]})
        self.follow("map", end)
        it = self.direct("iterator", "map", end)
        it_drop = self.direct("iter_drop", "iterator", it)
        self.direct("iter_pair", "iterator", it)
        recursive = self.direct("recursive", "iter_drop", it_drop)
        self.direct("pair", "iter_drop", it_drop)
        check(self.symbol["drop"] != self.symbol["recursive"] and
              len({it_drop, recursive, r["drop"]}) == 3, "distinct local and recursive drops")
        # A disjoint RMP diagnostic sharing this exact drop supplies the
        # two formatting targets and the content_unexpected body.
        rmp = self.choose("rmp_owned", {"drop": r["drop"]})
        self.follow("rmp_owned", rmp)
        unexpected = self.direct("unexpected", "rmp_owned", rmp)
        self.direct("expect", "rmp_owned", rmp)
        custom = self.direct("custom", "rmp_owned", rmp)
        borrowed = self.choose("json_borrowed", {"unexpected": unexpected})
        self.follow("json_borrowed", borrowed)
        # Independent target checks for imports. The JSON helper has a
        # same-shape invalid_value twin distinguished by literal bytes.
        got = {}
        for key, peer, off in (("panic", "iterator", 126), ("json_error", "json_borrowed", 42)):
            value = self.field(peer, self.reached[peer], off)
            name = self.symbol[key]
            target = self.rel[value]
            check(self.slot(key, target) == value and
                  self.bindings[name] == value, "GOT reuse " + key)
            field = 7 if key == "panic" else 75
            lit = self.literal(key)
            check(unique((a for a in self.matches(key) if self.field(key, a, field) == lit),
                         "literal-filtered " + key) == target, "GOT points at literal user")
            got[key] = dict(slot=hex(value), effective=hex(target), literal=hex(lit))
        fmt = self.choose("usize", {})
        check(self.blob.startswith(raw(self.constants["usize"]),
                                   self.field("usize", fmt, 20)-self.ro), "digit pairs")
        fmt_slots = sorted(slot for slot, to in self.rel.items() if to == fmt)
        length_peers = self.matches("length")
        check(len(fmt_slots) == 2 and len(length_peers) == 3, "aliased usize GOT")
        fmt_slot = unique((self.field("length", a, 36) for a in length_peers), "usize GOT users")
        check(fmt_slot in fmt_slots, "GOT selects formatter")
        self.observe(self.symbol["usize"], fmt_slot,
                     dict(formatter=hex(fmt), peers=list(map(hex, length_peers)), offset=36))
        got["usize"] = dict(slot=hex(fmt_slot), effective=hex(fmt), available=list(map(hex, fmt_slots)))
        sized = self.bindings[self.symbol["adapter"]]
        check(sized in self.rel and self.rel[sized] in self.image.fdes,
              "deallocator reaches an external FDE")
        adapter = self.fn["adapter"]
        n = self.image.fdes[self.rel[sized]]["end"] - self.rel[sized]
        check(len(raw(adapter)) != n, "allocator shim negative")
        got["adapter"] = dict(slot=hex(sized), effective=hex(self.rel[sized]), size=n,
                              probe_size=len(raw(adapter)), equivalent=False)
        lit = self.literal("length")
        self.observe(self.constants["length"]["symbol"], lit, dict(unique_literal=hex(lit)))
        # Genuine same-shape alternatives are never chosen on their own.
        # The two nonunique same-library targets come from shared symbols.
        alternatives = {}
        for a in self.matches("length"):
            check(self.field("length", a, 36) == fmt_slot and self.field("length", a, 70) == lit,
                  "disjoint length peers")
            alternatives[hex(a)] = [hex(self.field("length", a, k)) for k in (58, 80)]
        check(len(set(map(tuple, alternatives.values()))) > 1, "retain length alternatives")
        neighbors = [a for a in self.matches("variant")
                     if self.field("variant", a, 119) == custom]
        check(len(neighbors) >= 2 and min(neighbors) < r["length"] < max(neighbors),
              "length surrounded by diagnostic users")
        switch = self.switch(r["drop"], "drop")
        unwind = self.unwind_import()
        peers = {}
        for key, addr in sorted(self.reached.items()):
            fn = self.fn[key]
            peers[key] = dict(start=hex(addr), size=len(raw(fn)),
                              sha256=sha(self.image.body(addr, len(raw(fn)))))
        bodies, assignments = {}, {}
        for key, addr in r.items():
            bodies[key], assignments[key] = link(self.fn[key], addr, self.bindings)
        return bodies, dict(candidates=self.audit, selected=peers,
                            roots={k: hex(v) for k, v in r.items()},
                            root_relocations=assignments, literal=hex(lit),
                            bindings={name: dict(address=hex(value), witnesses=self.proof[name])
                                      for name, value in sorted(self.bindings.items())},
                            length_alternatives=alternatives, diagnostic_users=list(map(hex, neighbors)),
                            got=got, switch=switch, unwind=unwind)
