"""Link the emitted roots using only disjoint code, read-only data and dynamic relocations."""
from collections import defaultdict
from struct import iter_unpack, pack_into, unpack_from

from capture import BASE, USERS, check, frame, sha


def raw(r):
    return bytes.fromhex(r["raw"])


def only(items, what):
    items = list(items)
    check(len(items) == 1, f"{what} has {len(items)} candidates")
    return items[0]


def link(fn, address, bindings):
    data, fields, used = bytearray(raw(fn)), [], set()
    for off, kind, add, name in fn["fields"]:
        span = set(range(off, off+4))
        check(0 <= off <= len(data)-4 and not used.intersection(span) and
              kind in (2, 4, 9) and data[off:off+4] == bytes(4), "unlinked compiler field")
        used |= span
        base = bindings[name]
        delta = base + add - (address+off)
        pack_into("<i", data, off, delta)
        fields.append(dict(offset=off, kind=kind, addend=add, symbol=name, binding=hex(base),
                           displacement=delta, destination=hex(base+add+4)))
    return bytes(data), fields


class Search:
    def __init__(self, elf, obj, starts):
        self.elf = elf
        self.starts = starts
        self.fn = obj["functions"]
        self.const = obj["constants"]
        self.symbols = obj["symbols"]
        self.negative = obj["control"]
        self.sizes = defaultdict(list)
        for a, record in elf.fdes.items():
            self.sizes[record["end"]-a].append(a)
        check(all(a not in elf.fdes for a in starts.values()), "hidden roots")
        self.ro, self.text = self.section(".rodata")
        self.got, self.slots, self.rel = {}, defaultdict(list), {}
        self.imports = defaultdict(list)
        self.dyn = list(elf._symtab(".dynsym", ".dynstr"))
        first, slots = self.section(".got")
        for slot, info, add in iter_unpack("<QQq", self.section(".rela.dyn")[1]):
            if info == 8:
                check(slot not in self.rel, "single RELATIVE")
                self.rel[slot] = add
                if first <= slot <= first+len(slots)-8:
                    self.got[slot] = add
                    self.slots[add].append(slot)
            elif (info & 0xffffffff) == 6 and add == 0 and first <= slot <= first+len(slots)-8:
                self.imports[self.dyn[info >> 32][0]].append(slot)
        self.peers, self.bindings, self.witness = {}, {}, {}

    def section(self, name):
        sec = self.elf.secs[name]
        i = sec["offset"]
        return sec["address"], self.elf.data[i:i+sec["size"]]

    def bind(self, role, value, **details):
        symbol = self.symbols[role]
        check(symbol not in self.bindings, "unique role")
        self.bindings[symbol] = value
        self.witness[role] = dict(symbol=symbol, value=hex(value), **details)

    def matches(self, fn):
        code = raw(fn)
        matches = []
        for a in self.sizes[len(code)]:
            data = bytearray(self.elf.body(a, len(code)))
            for at, kind, _, _ in fn["fields"]:
                check(kind in (2, 4, 9) and code[at:at+4] == bytes(4), "compiler peer field")
                data[at:at+4] = bytes(4)
            if data == code and frame(self.elf.frame(a)) == fn["unwind"]:
                matches.append(a)
        return matches

    def consensus(self, role, users):
        symbol = self.symbols[role]
        witnesses = []
        for key in users:
            fn = self.fn[key]
            a = self.peers[key]
            code = self.elf.body(a, len(raw(fn)))
            offs = [off for off, kind, add, sym in fn["fields"]
                    if (sym, kind, add) == (symbol, 9, -4)]
            check(offs, "peer reference to " + role)
            for off in offs:
                slot = a+off+4+unpack_from("<i", code, off)[0]
                witnesses.append(dict(peer=key, start=hex(a), offset=off, slot=hex(slot)))
        addr = int(only({w["slot"] for w in witnesses}, "consistent users for "+role), 16)
        target = self.got[addr]
        check(target in self.elf.fdes, "effective function boundary")
        return addr, dict(effective=hex(target), size=self.elf.fdes[target]["end"]-target,
                          observations=witnesses)

    def functions(self):
        selected = {}
        for key, fn in self.fn.items():
            if key in BASE:
                continue
            a = only(self.matches(fn), key)
            self.peers[key] = a
            n = len(raw(fn))
            selected[key] = dict(start=hex(a), size=n, sha256=sha(self.elf.body(a, n)),
                                 same_size=len(self.sizes[n]))
        check(len(self.peers) == len(set(self.peers.values())), "distinct peers")
        check(len(raw(self.negative)) == 529 and not self.matches(self.negative),
              "short metadata must fail")
        alias, details = self.consensus("usize", ["backtrace", "column", "alloc_error", "slow_path"])
        candidates = self.slots[self.peers["usize"]]
        check(alias in candidates and len(candidates) == 2, "formatter GOT alias")
        self.bind("usize", alias, candidates=[hex(a) for a in sorted(candidates)], **details)
        for role, names in (("malloc", ["static_panic", "begin_panic", "to_vec"]),
                            ("sdallocx", ["elf_object", "library"])):
            slot, info = self.consensus(role, names)
            self.bind(role, slot, **info)
        for key, a in self.peers.items():
            if key in USERS or key == "usize":
                continue
            symbol = self.symbols[key]
            kind = only({kind for r in BASE for off, kind, add, name in self.fn[r]["fields"]
                         if symbol == name}, "use of "+key)
            base = only(self.slots[a], "slot of "+key) if kind == 9 else a
            self.bind(key, base, effective=hex(a), kind=kind)
        return selected

    def imported(self):
        for key in ("copy", "mkdir", "errno"):
            self.bind(key, only(self.imports[self.symbols[key]], key), relocation="GLOB_DAT")
        slot = only((a for a, info, add in iter_unpack("<QQq", self.section(".rela.plt")[1])
                     if info & 0xffffffff == 7 and add == 0 and
                     self.dyn[info >> 32][0] == self.symbols["resume"]), "unwind JUMP_SLOT")
        base, code = self.section(".plt")
        addr = only((base+i for i in range(len(code)-5) if code[i:i+2] == b"\xff\x25"
                     and base+i+6+unpack_from("<i", code, i+2)[0] == slot), "PLT resume")
        self.bind("resume", addr, slot=hex(slot), relocation="JUMP_SLOT")

    def literal(self, blob):
        i = self.text.find(blob)
        check(blob and i >= 0 and self.text.find(blob, i+1) < 0, "unique rodata literal")
        return self.ro+i

    def data(self):
        lit = raw(self.const["literal"])
        self.bind("literal", self.literal(lit), size=len(lit), sha256=sha(lit))
        desc = self.const["descriptor"]
        string = bytes.fromhex(desc["literal"])
        text = self.literal(string)
        base, content = self.section(".data.rel.ro")
        def descriptors(blob):
            return [at for at, ptr in self.rel.items() if ptr == text
                    and base <= at <= base+len(content)-24
                    and content[at-base+8:at-base+24] == blob[8:]]
        address = only(descriptors(raw(desc)), "descriptor from compiler length and kind")
        wrong_kind = bytearray(raw(desc))
        wrong_kind[16] ^= 1
        check(not descriptors(wrong_kind), "incorrect descriptor kind")
        wrong_string = bytearray(lit)
        wrong_string[1] ^= 1
        check(self.text.find(wrong_string) < 0, "incorrect format literal")
        check(address % 8 == 0 and not any(address < a < address+24 for a in self.rel),
              "one descriptor RELATIVE")
        self.bind("descriptor", address, literal=hex(text), length=len(string),
                  suffix=raw(desc)[8:].hex())

    def table(self, cells):
        start = self.starts["create"]
        check(len(cells) == 12 and all(k == i*4 and op == 2 for i, (k, op, _) in enumerate(cells)),
              "PC32 compiler cells")
        target = start+cells[0][2]
        hits = []
        for i in range(0, len(self.text)-47, 4):
            a = self.ro+i
            if a + unpack_from("<i", self.text, i)[0] != target:
                continue
            if all(a+at+unpack_from("<i", self.text, i+at)[0] == start+add
                   for at, _, add in cells):
                hits.append(a)
        return hits

    def switch(self):
        cells = self.const["switch"]["cells"]
        address = only(self.table(cells), "switch")
        bad = [r.copy() for r in cells]
        bad[-1][2] += 4
        check(not self.table(bad), "changed switch cell")
        addends = [add for k, kind, add, sym in self.fn["create"]["fields"]
                   if sym == self.symbols["switch"] and kind == 2]
        check(addends == [-4, 12, 28], "three adjacent subtable bases")
        labels = [hex(self.starts["create"]+add-at+16*(at//16)) for at, _, add in cells]
        i = address-self.ro
        self.bind("switch", address, targets=labels, sha256=sha(self.text[i:i+48]),
                  changed_table_candidates=0)

    def controls(self):
        fmt = self.witness["usize"]
        [alias] = [int(a, 16) for a in fmt["candidates"] if a != fmt["value"]]
        def addr(role):
            return self.bindings[self.symbols[role]]
        variants = [
            ("create", "switch", addr("switch")+16),
            ("create", "metadata", addr("as_path")),
            ("create", "malloc", addr("sdallocx")),
            ("create", "mkdir", addr("copy")),
            ("nul", "usize", alias),
            ("display", "pad", addr("write"))]
        results = []
        for key, role, target in variants:
            sym = self.symbols[role]
            data, fields = link(self.fn[key], self.starts[key], {**self.bindings, sym: target})
            offsets = [f["offset"] for f in fields if f["symbol"] == sym]
            check(offsets and target != addr(role), "different control")
            results.append(dict(key=key, role=role, substitute=hex(target), offsets=offsets,
                                bytes_at_fields=[data[k:k+4].hex() for k in offsets], sha256=sha(data)))
        return results

    def run(self):
        peers = self.functions()
        self.imported()
        self.data()
        self.switch()
        check(set(self.bindings) == set(self.symbols.values()), "all symbols")
        bodies, fields = {}, {}
        for key, a in self.starts.items():
            bodies[key], fields[key] = link(self.fn[key], a, self.bindings)
        return bodies, dict(roots={k: hex(v) for k, v in self.starts.items()},
                            sha256={k: sha(b) for k, b in bodies.items()}, bindings=self.witness,
                            root_relocations=fields, selected=peers, alternatives=self.controls(),
                            short_metadata_candidates=[])
