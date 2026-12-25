"""Resolve six registry operands using disjoint peers on a redacted ELF."""
from collections import defaultdict
from struct import iter_unpack, pack_into, unpack_from

from capture import check, field, frame, raw, sha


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
    """The only target input is a view with both code ranges and both FDEs removed."""

    def __init__(self, elf, obj, starts):
        self.elf = elf
        self.obj = obj
        self.functions = obj["functions"]
        self.starts = starts
        check(all(a not in elf.fdes for a in starts.values()), "registry redactions")
        self.sizes = defaultdict(list)
        self.bindings = {}
        self.evidence = {}
        for a, extent in elf.fdes.items():
            self.sizes[extent["end"]-a].append(a)

    def section(self, name):
        s = self.elf.secs[name]
        return self.elf.data[s["offset"]:s["offset"]+s["size"]]

    def find(self, role, template):
        if "raw" in template:
            n, offsets, digest = (len(raw(template)), [v[0] for v in template["fields"]],
                                  sha(raw(template)))
        else:
            n, offsets, digest = template["length"], [], template["body_sha256"]
        hits = []
        for a in sorted(self.sizes[n]):
            data = bytearray(self.elf.body(a, n))
            for off in offsets:
                check(0 <= off <= n-4, "peer field")
                data[off:off+4] = bytes(4)
            if sha(data) == digest:
                hits.append(a)
        a = only(hits, role)
        self.evidence[role] = dict(start=hex(a), unlinked_sha256=digest, size=n,
                                   same_size=len(self.sizes[n]), offsets=offsets,
                                   body_sha256=sha(self.elf.body(a, n)))
        if "unwind" in template:
            check(template["unwind"] == frame(self.elf.frame(a)), "complete peer unwind "+role)
            for symbol in template["symbols"]:
                check(self.bindings.setdefault(symbol, a) == a, "alias")
        return a

    def imports(self):
        table = list(self.elf._symtab(".dynsym", ".dynstr"))
        got = self.elf.secs[".got"]
        relative, imports = defaultdict(list), defaultdict(list)
        for addr, info, add in iter_unpack("<QQq", self.section(".rela.dyn")):
            if not got["address"] <= addr < got["address"] + got["size"]:
                continue
            if info == 8:
                relative[add].append(addr)
            if info & 0xffffffff == 6 and not add:
                imports[table[info >> 32][0]].append(addr)
        slots = {}
        for key in ("memcmp", "memcpy"):
            slot = self.bindings[key] = only(imports[key], key+" GLOB_DAT")
            slots[key] = dict(slot=hex(slot), kind="GLOB_DAT")
        for key, template in sorted(self.obj["native"].items()):
            a = self.find(key, template)
            slot = self.bindings[key] = only(relative[a], key+" RELATIVE")
            slots[key] = dict(slot=hex(slot), kind="RELATIVE", addend=hex(a))
        return slots

    def run(self):
        peers = {key: self.find(key, self.functions[key])
                 for key in ("vacant", "occupied", "recurse", "tracking")}
        slots = self.imports()
        outgoing = []
        for role, off, callee in (("vacant", 88, "recurse"), ("occupied", 35, "tracking")):
            sym = field(self.functions[role], off)
            check(sym in self.functions[callee]["symbols"], "same ET_REL symbol")
            a = peers[role]
            dest = a+off+4+unpack_from("<i", self.elf.body(a+off, 4))[0]
            check(dest == self.bindings[sym] == peers[callee], "independent second hop")
            outgoing.append(dict(role=role, field=off, destination=hex(dest), peer=callee))
        bodies, rows, alternatives = {}, {}, []
        for key, off, child, other in (("insert", 323, "vacant", "occupied"),
                                        ("remove", 258, "occupied", "vacant")):
            fn = self.functions[key]
            sym = field(fn, off)
            check(sym in self.functions[child]["symbols"] and
                  {x[3] for x in fn["fields"]} == {sym, "memcmp", "_rjem_sdallocx"},
                  "typed map edge")
            bodies[key], rows[key] = link(fn, self.starts[key], self.bindings)
            for symbol, role, replacement in ((sym, child, peers[other]),
                                               ("memcmp", "memcmp", self.bindings["memcpy"]),
                                               ("_rjem_sdallocx", "_rjem_sdallocx",
                                                self.bindings["_rjem_malloc"])):
                bad, fields = link(fn, self.starts[key], {**self.bindings, symbol: replacement})
                [at] = [v["offset"] for v in fields if v["symbol"] == symbol]
                alternatives.append(dict(key=key, role=role, substitute=hex(replacement), offsets=[at],
                                         bytes_at_fields=[bad[at:at+4].hex()], sha256=sha(bad)))
        return bodies, dict(roots={k: hex(v) for k, v in self.starts.items()},
                            sha256={k: sha(v) for k, v in bodies.items()}, root_relocations=rows,
                            peers=self.evidence, imports=slots, second_hop=outgoing,
                            alternatives=alternatives)
