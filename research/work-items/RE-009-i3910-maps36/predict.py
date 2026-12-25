"""Place the four maps exclusively from typed edges and disjoint ELF observations."""
from collections import defaultdict
from struct import iter_unpack, pack_into, unpack_from

import unwind_compare_115 as u
from capture import check, field, frame, raw, sha, shape


def only(items, msg):
    values = list(items)
    check(len(values) == 1, f"{msg} has {len(values)} candidates")
    return values[0]


def normalized(record):
    return dict(record, cfa=u.trimmed(bytes.fromhex(record["cfa"])).hex())


def link(fn, start, bindings):
    code, occupied, fields = bytearray(raw(fn)), set(), []
    for k, kind, add, sym in fn["fields"]:
        span = set(range(k, k+4))
        check(0 <= k <= len(code)-4 and not occupied.intersection(span) and
              kind in (4, 9) and add == -4 and not any(code[k:k+4]), "unlinked field")
        occupied.update(span)
        dest = bindings[sym]
        value = dest + add - (start+k)
        pack_into("<i", code, k, value)
        fields.append(dict(offset=k, kind=kind, addend=add, symbol=sym,
                           destination=hex(dest), displacement=value))
    return bytes(code), fields


class Search:
    def __init__(self, elf, obj, starts):
        self.elf = elf
        self.obj = obj
        self.fn = dict(obj["functions"], archive=obj["archive"])
        self.starts = starts
        check(all(a not in elf.fdes for a in starts.values()), "roots present")
        self.group, self.slots = defaultdict(list), defaultdict(list)
        for a, row in elf.fdes.items():
            self.group[row["end"]-a].append(a)
        got = elf.secs[".got"]
        for at, kind, add in iter_unpack("<QQq", self.section(".rela.dyn")):
            if got["address"] <= at < got["address"]+got["size"] and kind == 8:
                self.slots[add].append(at)
        self.plan, self.matches, self.dests = {}, {}, {}
        self.assigned, self.witnesses, self.peer_bindings = {}, [], {}

    def section(self, name):
        s = self.elf.secs[name]
        return self.elf.data[s["offset"]:s["offset"]+s["size"]]

    def find(self, name, template):
        row = shape(template) if "raw" in template else template
        size = row["size"]
        candidates, info = [], []
        for a in sorted(self.group[size]):
            data = bytearray(self.elf.body(a, size))
            for off in row["offsets"]:
                check(0 <= off <= size-4, "peer field span")
                data[off:off+4] = bytes(4)
            if sha(data) != row["sha256"]:
                continue
            evidence = dict(address=hex(a), sha256=sha(self.elf.body(a, size)))
            if "unwind" in template:
                actual = frame(self.elf.frame(a))
                obj = template["unwind"]
                delta = (len(actual["cfa"])-len(obj["cfa"]))//2
                check(abs(delta) <= 4 and normalized(obj) == normalized(actual),
                      "peer frame "+name+" "+hex(a))
                evidence["cfa_padding_delta"] = delta
            candidates.append(a)
            info.append(evidence)
        self.plan[name] = dict(template_sha256=row["sha256"], size=size, offsets=row["offsets"],
                               same_size=len(self.group[size]), candidates=info)
        self.matches[name] = candidates
        return candidates

    def edge(self, name, start, off):
        check(start in self.matches[name] and off in self.plan[name]["offsets"], "disjoint peer")
        dest = start+off+4+unpack_from("<i", self.elf.body(start+off, 4))[0]
        self.witnesses.append(dict(name=name, start=hex(start), offset=off, destination=hex(dest)))
        return dest

    def observe(self, symbol, destination):
        check(self.assigned.setdefault(symbol, destination) == destination, "symbol conflict")

    def pin(self, name, destination):
        check(destination in self.matches[name], "incompatible "+name)
        self.dests[name] = destination
        self.peer_bindings[name] = hex(destination)
        if name in self.fn:
            for symbol in self.fn[name]["symbols"]:
                self.observe(symbol, destination)
        return destination

    def direct(self, name):
        return self.pin(name, only(self.matches[name], name))

    def follow(self, name, start, offsets):
        return only({self.edge(name, start, k) for k in offsets}, name+" agreement")

    def imports(self):
        for role, template in self.obj["native"].items():
            self.find(role, template)
            a = self.direct(role)
            slot = only(self.slots[a], "GOT for "+role)
            self.observe(role if role != "panic_in_cleanup" else field(self.fn["snapshot"], 190), slot)
            self.peer_bindings[role+" GOT"] = hex(slot)
        check(self.matches["panic"] == self.matches["panic_in_cleanup"], "panic compiler peer")
        dyn = list(self.elf._symtab(".dynsym", ".dynstr"))
        slot = only((p for p, kind, add in iter_unpack("<QQq", self.section(".rela.plt"))
                     if kind & 0xffffffff == 7 and add == 0 and
                     dyn[kind >> 32][0] == "_Unwind_Resume"), "resume JUMP_SLOT")
        base, block = self.elf.secs[".plt"]["address"], self.section(".plt")
        stub = only((base+i for i in range(len(block)-5) if block[i:i+2] == b"\xff\x25"
                     and base+i+6+unpack_from("<i", block, i+2)[0] == slot), "resume PLT")
        self.observe("_Unwind_Resume", stub)
        self.peer_bindings["resume PLT"] = hex(stub)
        self.peer_bindings["resume JUMP_SLOT"] = hex(slot)

    def check_edges(self, name):
        for off, kind, add, symbol in self.fn[name]["fields"]:
            if symbol in self.assigned:
                check(self.edge(name, self.dests[name], off) == self.assigned[symbol],
                      "edge disagrees "+name)

    def properties(self):
        navigator = self.direct("property_next")
        for name, tmpl in sorted(self.obj["cross"]["properties"].items()):
            self.find(name, tmpl)
            start = self.direct(name)
            check(self.follow(name, start, tmpl["drops"]) == self.starts["properties"],
                  "property caller")
            check(self.follow(name, start, tmpl["navigator"]) == navigator, "property navigator")
        self.check_edges("property_next")

    def families(self):
        # LLVM emitted the raw pointer and owned family iterators as two
        # STT_FUNC names on the very same compiler section. Resolve that section
        # from the constructor fold and its guard, outside the clear function.
        fold = self.direct("family_fold")
        guard = self.pin("family_guard", self.edge("family_fold", fold, 328))
        a = self.follow("family_fold", fold, [103, 198, 247])
        b = self.follow("family_guard", guard, [21, 71])
        check(a == b, "constructor and its guard")
        self.pin("family_next", a)
        check(len(self.matches["family_next"]) == 3, "retain alternative navigators")
        for key in ("family_next", "family_guard", "family_fold"):
            self.check_edges(key)
        drops = self.find("family_drop", self.obj["cross"]["family_drop"])
        check(len(drops) == 3, "three other family drops")
        for a in drops:
            for k, sym in ((122, "rocksdb_column_family_handle_destroy"), (139, "_rjem_sdallocx")):
                check(self.edge("family_drop", a, k) == self.assigned[sym], "same family release")

    def snapshot(self):
        prefix = self.direct("prefix")
        self.pin("record", self.follow("prefix", prefix, [63, 108]))
        fold = self.direct("snapshot_fold")
        check(self.follow("snapshot_fold", fold, [343, 385]) == self.starts["snapshot"],
              "two incoming fold references")
        self.check_edges("prefix")
        self.check_edges("snapshot_fold")
        self.check_edges("record")

    def archive(self):
        data = self.obj["archive_users"]
        parent = data["parent"]
        candidates = self.find("checked_archive_row", parent)
        check(len(candidates) == 2, "two row clones")
        anchors = [a for a in candidates if self.edge("checked_archive_row", a, 672) ==
                   self.starts["archive"]]
        self.pin("checked_archive_row", only(anchors, "typed cleanup caller"))
        for symbol, callee in data["callees"].items():
            role = {430: "archive_tree", 388: "archive_slice", 20: "archive_panic"}[callee["size"]]
            matches = self.find(role, callee)
            offsets = [int(k) for k, sym in parent["targets"].items() if sym == symbol]
            value = only({self.follow("checked_archive_row", a, offsets) for a in candidates},
                         "agreement between row copies")
            if role == "archive_panic":
                check(self.slots[only(matches, "archive panic")] == [value], "archive panic slot")
            else:
                check(len(matches) == 3, "archive alternatives")
                self.pin(role, value)
            self.observe(symbol, value)

    def counterexamples(self):
        # Every rejected alternative is a real matched compiler template.
        controls = []
        for root, off, peer in (("families", 120, "family_next"), ("snapshot", 65, "record"),
                                ("archive", 150, "archive_tree"), ("archive", 186, "archive_slice")):
            symbol = field(self.fn[root], off)
            for address in self.matches[peer]:
                if address == self.assigned[symbol]:
                    continue
                variant, rows = link(self.fn[root], self.starts[root], {**self.assigned, symbol: address})
                changed = [v["offset"] for v in rows if v["symbol"] == symbol]
                controls.append(dict(key=root, role=peer, substitute=hex(address), offsets=changed,
                                     bytes_at_fields=[variant[k:k+4].hex() for k in changed],
                                     sha256=sha(variant)))
        return controls

    def run(self):
        for key, fn in self.fn.items():
            if key in self.starts:
                for symbol in fn["symbols"]:
                    self.observe(symbol, self.starts[key])
            else:
                self.find(key, fn)
        self.imports()
        self.properties()
        self.families()
        self.snapshot()
        self.archive()
        bodies, rows = {}, {}
        for key, start in self.starts.items():
            bodies[key], rows[key] = link(self.fn[key], start, self.assigned)
        return bodies, dict(roots={k: hex(v) for k, v in self.starts.items()},
                            sha256={k: sha(b) for k, b in bodies.items()}, root_relocations=rows,
                            peers=self.plan, bindings=self.peer_bindings, observations=self.witnesses,
                            alternatives=self.counterexamples())
