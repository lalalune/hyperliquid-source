"""Predict three recursive clone sections from disjoint callers and sibling data."""
from collections import defaultdict
from struct import iter_unpack, pack_into, unpack_from

import capstone as cs

from capture import check, field, raw, sha
from liveness import test as liveness_test


def only(items, msg):
    values = list(items)
    check(len(values) == 1, f"{msg} has {len(values)} candidates")
    return values[0]


def link(fn, start, bindings):
    code, occupied, fields = bytearray(raw(fn)), set(), []
    for k, kind, add, sym in fn["fields"]:
        span = set(range(k, k+4))
        check(0 <= k <= len(code)-4 and not occupied.intersection(span) and
              kind in (2, 4, 9) and add == -4 and not any(code[k:k+4]), "unlinked field")
        occupied.update(span)
        dest = bindings[sym]
        value = dest + add - (start+k)
        pack_into("<i", code, k, value)
        fields.append(dict(offset=k, kind=kind, addend=add, symbol=sym,
                           destination=hex(dest), displacement=value))
    return bytes(code), fields



class Search:
    def __init__(self, elf, obj, starts):
        self.elf, self.starts, self.obj = elf, starts, obj
        self.fn = obj["functions"]
        self.d = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
        self.d.detail = True
        check(all(a not in elf.fdes for a in starts.values()), "root masking")
        self.sizes = defaultdict(list)
        for start, f in elf.fdes.items():
            self.sizes[f["end"]-start].append(start)
        self.dynamic = list(iter_unpack("<QQq", self.section(".rela.dyn")))
        self.relative = {a: dest for a, kind, dest in self.dynamic if kind == 8}
        self.imports, self.slots = {}, {}
        self.anchors = {}

    def section(self, key):
        sec = self.elf.secs[key]
        return self.elf.data[sec["offset"]:sec["offset"]+sec["size"]]

    def edge(self, a, k):
        return a+k+4+unpack_from("<i", self.elf.body(a+k, 4))[0]

    def find(self, size, digest, fields=()):
        found = []
        for a in sorted(self.sizes[size]):
            v = bytearray(self.elf.body(a, size))
            for k, *_ in fields:
                check(0 <= k <= size-4, "field bounds")
                v[k:k+4] = bytes(4)
            if sha(v) == digest:
                found.append(a)
        return found

    def bindings(self):
        got = self.elf.secs[".got"]
        gl, gh = got["address"], got["address"]+got["size"]
        for key, row in sorted(self.obj["sources"]["support"].items()):
            src = row["source"]
            a = only(self.find(src["length"], src["body_sha256"]), key+" complete source")
            addr = only((p for p, dst in self.relative.items() if gl <= p < gh and dst == a), key)
            self.anchors[key] = dict(start=hex(a), slot=hex(addr), role="RELATIVE")
            self.slots[key] = addr
        dyn = list(self.elf._symtab(".dynsym", ".dynstr"))
        copy = only((p for p, info, add in self.dynamic if gl <= p < gh and
                     info & 0xffffffff == 6 and not add and dyn[info >> 32][0] == "memcpy"),
                    "memcpy GLOB_DAT")
        self.slots["memcpy"] = copy
        self.anchors["memcpy"] = dict(slot=hex(copy), role="GLOB_DAT")
        u = only((p for p, info, add in iter_unpack("<QQq", self.section(".rela.plt"))
                  if info & 0xffffffff == 7 and not add and dyn[info >> 32][0] == "_Unwind_Resume"),
                 "unwind JUMP_SLOT")
        code, base = self.section(".plt"), self.elf.secs[".plt"]["address"]
        stub = only((base+i for i in range(len(code)-5) if code[i:i+2] == b"\xff\x25" and
                     base+i+6+unpack_from("<i", code, i+2)[0] == u), "unwind PLT")
        self.slots["_Unwind_Resume"] = stub
        self.anchors["_Unwind_Resume"] = dict(slot=hex(u), role="JUMP_SLOT", stub=hex(stub))
        for k, kind, _, name in self.fn["clone"]["fields"]:
            if kind == 9 or name == "_Unwind_Resume":
                key = only((name_short for name_short in self.slots if name.endswith(name_short)),
                           "compiler symbol "+name)
                self.imports[name] = self.slots[key]

    def data_candidates(self):
        section = self.section(".rodata")
        base = self.elf.secs[".rodata"]["address"]
        relro = self.elf.secs[".data.rel.ro"]
        lo, hi = relro["address"], relro["address"]+relro["size"]
        buckets = {}
        data = self.obj["data"]
        for tag, rec in sorted(data.items()):
            literal = rec["filename"].encode() if "filename" in rec else raw(rec)
            i, positions = -1, set()
            while True:
                i = section.find(literal, i+1)
                if i < 0:
                    break
                positions.add(base+i)
            if "filename" in rec:
                locations = set()
                for address, dest in self.relative.items():
                    if dest in positions and lo <= address <= hi-24:
                        start = relro["offset"]+address-lo
                        if self.elf.data[start+8:start+24] == raw(rec)[8:]:
                            locations.add(address)
                positions = locations
            check(positions, "Location or assertion "+tag)
            buckets[tag] = sorted(positions)
        check(buckets["886"] == buckets["911"] and
              [a+24 for a in buckets["956"]] == buckets["outer"], "compiler record pairing")
        return buckets

    def scanners(self):
        # All three cold outer clone callsites are found from compiler sections.
        views = {}
        for label, ref in sorted(self.obj["sources"]["callers"].items()):
            candidates = self.find(ref["size"], ref["sha256"], ref["fields"])
            check(len(candidates) == (1 if label == "scan" else 2), "complete scanner population")
            for a in candidates:
                by_role = defaultdict(list)
                body = self.elf.body(a, ref["size"])
                ins = {op.address-a+1: op for op in self.d.disasm(body, a) if op.mnemonic == "call"}
                for k, kind, delta, role in ref["fields"]:
                    if role not in ("clone", "dying", "map_location", "drop_map"):
                        continue
                    if role != "map_location":
                        check(k in ins and ins[k].size == 5 and kind == 4 and
                              ins[k].operands[0].imm == self.edge(a, k), "scanner E8 "+role)
                    check(delta == -4, "scanner displacement")
                    by_role[role].append(k)
                check({k: len(v) for k, v in by_role.items()} ==
                      dict(clone=1, drop_map=1, map_location=1, dying=4), "caller roles")
                targets = {k: only({self.edge(a, i) for i in offsets}, "consistent "+k)
                           for k, offsets in by_role.items()}
                role = only((key for key, address in self.starts.items() if address == targets["clone"]),
                            "incoming call to a held-out clone")
                check(role not in views, "one checkpoint caller")
                views[role] = dict(start=hex(a), length=ref["size"], sha256=sha(body), compiler=label,
                                   offsets=dict(by_role), targets={k: hex(v) for k, v in targets.items()})
        check(views.keys() == self.starts.keys(), "three scanner edges")
        return views

    def sibling_data(self, buckets):
        # Select disjoint, self-recursive witnesses entirely from their own code.
        roles = set(buckets) - {"911", "outer"}
        addresses = {addr: tag for tag in roles for addr in buckets[tag]}
        required = {self.slots[k] for k in ("_rjem_malloc", "5panic", "13unwrap_failed",
                                            "16panic_in_cleanup", "18handle_alloc_error")}
        witnesses, incomplete = defaultdict(list), {}
        for a, f in sorted(self.elf.fdes.items()):
            size = f["end"]-a
            if not 500 <= size <= 5100:
                continue
            group = [key for key, base in self.starts.items() if abs(base-a) < 1 << 20]
            if not group:
                continue
            key = only(group, "disjoint sibling regions")
            body = self.elf.body(a, size)
            k = -1
            while True:
                k = body.find(b"\xe8", k+1)
                if k < 0 or k+5 > size:
                    break
                if k+5+unpack_from("<i", body, k+1)[0]:
                    continue
                recursive, refs = [], set()
                for op in self.d.disasm(body, a):
                    if op.mnemonic == "call" and op.operands[0].type == cs.CS_OP_IMM and op.operands[0].imm == a:
                        recursive.append(op.address-a)
                    refs.update(op.address+op.size+v.mem.disp for v in op.operands
                                if v.type == cs.CS_OP_MEM and v.mem.base == cs.x86.X86_REG_RIP)
                if recursive and required <= refs:
                    payloads = [(addresses[x], x) for x in sorted(refs & addresses.keys())]
                    check(len(dict(payloads)) == len(payloads), "unambiguous sibling data")
                    selected = dict(payloads)
                    if selected.keys() == roles:
                        witnesses[key].append((a, selected))
                    else:
                        incomplete[hex(a)] = dict(group=key, missing=sorted(roles-selected.keys()),
                                                  partial={k: hex(x) for k, x in selected.items()})
                break
        data, output, siblings = {}, {}, set()
        for name, rows in witnesses.items():
            first = rows[0][1]
            check(len(rows) >= 2 and all(r == first for a, r in rows), "sibling consensus")
            data[name] = dict(first)
            data[name]["911"] = first["886"]
            output[name] = dict(roots=[hex(a) for a, _ in rows],
                                bindings={k: hex(v) for k, v in data[name].items()})
            siblings.update(a for a, _ in rows)
        for a, row in incomplete.items():
            found = output[row["group"]]["bindings"]
            check(all(v == found[tag] for tag, v in row["partial"].items()), "partial conflict")
        check(len(siblings) == 256 and len(incomplete) == 1, "witness counts")
        return data, dict(groups=output, incomplete=incomplete), siblings

    def destructors(self, scans, siblings):
        fn = self.fn["drop"]
        matches = self.find(len(raw(fn)), sha(raw(fn)), fn["fields"])
        drops = {}
        for a in matches:
            check(self.edge(a, 98) == self.edge(a, 135) and
                  self.edge(a, 122) == self.slots["_rjem_sdallocx"], "paired iterator calls")
            drops[a] = self.edge(a, 98)
        output, ambiguous = {}, []
        for key, scan in scans.items():
            allowed = [a for a, peer in drops.items() if hex(peer) == scan["targets"]["dying"]]
            check(int(scan["targets"]["drop_map"], 16) in allowed and len(allowed) in (1, 2),
                  "outer drop compatible with scan iterator")
            if len(allowed) > 1:
                ambiguous.append(allowed)
            output[key] = allowed
        chosen, live = liveness_test(self.elf, self.d, drops, siblings, only(ambiguous, "single tie"))
        return output, {key: variants[0] if len(variants) == 1 else chosen
                        for key, variants in output.items()}, live

    def run(self):
        self.bindings()
        scans = self.scanners()
        buckets = self.data_candidates()
        data, siblings, complete = self.sibling_data(buckets)
        options, chosen, census = self.destructors(scans, complete)
        fn = self.fn["clone"]
        existing = self.find(len(raw(fn)), sha(raw(fn)), fn["fields"])
        check(not existing, "all aliases held out")
        bodies, records = {}, {}
        for key, start in self.starts.items():
            outer = data[key]["956"]+24
            check(hex(outer) == scans[key]["targets"]["map_location"] and outer in buckets["outer"],
                  "independent outer callsite check")
            bindings = dict(self.imports)
            for name in fn["symbols"]:
                bindings[name] = start
            for k, dest in data[key].items():
                name = field(fn, int(k))
                check(bindings.setdefault(name, dest) == dest, "repeated data symbol")
            drop_name = field(fn, 1148)
            bindings[drop_name] = chosen[key]
            body, placed = link(fn, start, bindings)
            trials = []
            for variant in options[key]:
                linked, _ = link(fn, start, {**bindings, drop_name: variant})
                trials.append(dict(drop=hex(variant), sha256=sha(linked)))
            records[key] = dict(start=hex(start), link=placed, sha256=sha(body), trials=trials,
                                rule="conditional_liveness" if len(trials) > 1 else "unique_iterator",
                                drop=hex(chosen[key]))
            bodies[key] = body
        return bodies, dict(records=records, imports=self.anchors, scanners=scans, siblings=siblings,
                            data_candidates={k: list(map(hex, v)) for k, v in buckets.items()},
                            liveness=census, other_equal_sizes=list(map(hex, sorted(self.sizes[1205]))))
