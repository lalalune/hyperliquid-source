"""Resolve the five missing functions without using their instruction or FDE bytes."""
from struct import iter_unpack, pack_into, unpack_from

from capture import check, raw, sha, shape
from export import START, LENGTH
from predict import Search, only


def assemble(fn, start, bindings):
    code = bytearray(raw(fn))
    fields, occupied, symbols = [], set(), {}
    check(set(bindings) == {k for k, *_ in fn["fields"]}, "complete binding set")
    for k, kind, add, sym in fn["fields"]:
        span = set(range(k, k+4))
        check(0 <= k <= len(code)-4 and not occupied.intersection(span) and
              kind in (2, 4, 9) and add == -4 and not any(code[k:k+4]), "unlinked field")
        occupied.update(span)
        name, dest = bindings[k]
        check(symbols.setdefault(sym, dest) == dest, "inconsistent resolution within object")
        disp = dest + add - (start+k)
        pack_into("<i", code, k, disp)
        fields.append(dict(offset=k, kind=kind, addend=add, symbol=sym, role=name,
                           destination=hex(dest), displacement=disp))
    return bytes(code), fields


class Graph(Search):
    def __init__(self, elf, src):
        super().__init__(elf, dict(functions=src["functions"], archive=src["templates"]["map"]), START)
        self.src = src
        self.meta = {}
        for name, entry in src["templates"].items():
            self.find(name, entry)
        self.find("formatter_twins", shape(self.fn["custom"]))

    def got(self, role):
        target = self.direct(role)
        slot = only(self.slots[target], "GOT for "+role)
        check(int(self.elf.slots[slot], 16) == target, "relative GOT")
        self.peer_bindings[role+" GOT"] = hex(slot)
        return slot

    def resume(self):
        dyn = list(self.elf._symtab(".dynsym", ".dynstr"))
        slot = only((p for p, kind, add in iter_unpack("<QQq", self.section(".rela.plt"))
                     if kind & 0xffffffff == 7 and add == 0 and
                     dyn[kind >> 32][0] == "_Unwind_Resume"), "resume JUMP_SLOT")
        base, block = self.elf.secs[".plt"]["address"], self.section(".plt")
        stub = only((base+i for i in range(len(block)-5) if block[i:i+2] == b"\xff\x25"
                     and base+i+6+unpack_from("<i", block, i+2)[0] == slot), "resume PLT")
        self.peer_bindings["resume PLT"] = hex(stub)
        self.peer_bindings["resume JUMP_SLOT"] = hex(slot)
        return stub

    def switch(self, name, start):
        # R_X86_64_PC32 for each code label. B + signed32 at B + k is the case target.
        entries = self.src["tables"][name]
        check([v[:2] for v in entries] == [[i, 2] for i in range(0, 28, 4)], "seven labels")
        offsets = [add-k for k, _, add in entries]
        check(all(0 <= off < len(raw(self.fn[name])) for off in offsets), "local jump targets")
        ro = self.section(".rodata")
        base = self.elf.secs[".rodata"]["address"]
        check(base % 4 == 0, "rodata alignment")
        matches = []
        for i, (word,) in enumerate(iter_unpack("<i", ro[:len(ro)//4*4])):
            addr = base+i*4
            if addr + word != start + offsets[0] or len(ro)-4*i < 28:
                continue
            code = bytearray(28)
            for k, _, add in entries:
                pack_into("<i", code, k, start+add-(addr+k))
            if ro[i*4:i*4+28] == code:
                matches.append((addr, code))
        addr, code = only(matches, "unique table "+name)
        self.meta[name+"_table"] = dict(base=hex(addr), origin=hex(start), raw=code.hex(),
                                        label_offsets=offsets, sha256=sha(code), matches=len(matches),
                                        words_scanned=len(ro)//4)
        return addr

    def descriptor(self, k, addr):
        desc = self.src["data"][k]
        if "location" in desc:
            off = self.elf._offset(".data.rel.ro", addr)
            path = int(self.elf.slots[addr], 16)
            p = self.elf._offset(".rodata", path)
            n, line, column = unpack_from("<QII", self.elf.data, off+8)
            loc = [self.elf.data[p:p+n].decode(), line, column]
            check(loc == desc["location"], "caller Location")
            return dict(address=hex(addr), path=hex(path), location=loc)
        expected = bytes.fromhex(desc["data"])
        off = self.elf._offset(".data.rel.ro" if desc["pointers"] else ".rodata", addr)
        data = self.elf.data[off:off+len(expected)]
        refs = {str(i): self.elf.slots[addr+i] for i in range(0, len(data), 8) if addr+i in self.elf.slots}
        check(data == expected and list(map(int, refs)) == desc["pointers"] and
              all(int(ptr, 16) in self.elf.fdes for ptr in refs.values()), "String formatting object")
        return dict(address=hex(addr), sha256=sha(data), relative=refs)

    def siblings(self, reader, unwrap):
        args = self.pin("args", self.follow("reader", reader, [1084, 6246, 10693, 10779, 10865, 10951, 11034]))
        # The anchors are independent. The decoder and the end of the omitted
        # custom body lead to siblings which must agree on all five objects.
        def after(a, n):
            return (a + n + 15) & -16
        fc = self.pin("custom213", after(args, self.plan["args"]["size"]))
        fa = self.pin("custom349", after(START["custom"], LENGTH["custom"]))
        fb = self.pin("custom309", after(fa, self.plan["custom349"]["size"]))
        keys = {196: [57, 126, 133, 140, 156], 349: [137, 171, 178, 185, 201],
                309: [107, 141, 148, 155, 171], 213: [57, 143, 150, 157, 173]}
        def group(n, a):
            return tuple(self.edge("custom"+str(n), a, i) for i in keys[n])
        chosen = only({group(349, fa), group(309, fb), group(213, fc)}, "independent format witnesses")
        self.pin("custom196", only((x for x in self.matches["custom196"] if group(196, x) == chosen),
                                   "older sibling"))
        check(chosen[-1] == unwrap, "unwrap GOT")
        d = dict(zip((62, 134, 141, 148), chosen[:-1], strict=True))
        self.meta["formatter_data"] = {str(k): self.descriptor(k, a) for k, a in d.items()}
        return d

    def run(self):
        alloc, panic = self.got("_rjem_sdallocx"), self.got("panic_in_cleanup")
        resume, unwrap = self.resume(), self.got("unwrap")
        check(self.matches["panic"] == self.matches["panic_in_cleanup"], "panic GOT peer")
        reader, visitor, snapshot = (self.direct(k) for k in ("reader", "visitor", "snapshot"))
        row = self.pin("row", self.follow("reader", reader, [9479, 11343]))
        mp = self.pin("map", self.follow("reader", reader, [11420, 12143]))
        check(mp == self.edge("visitor", visitor, 1832) == self.edge("row", row, 672), "map agreement")
        sl = self.pin("slice", self.follow("row", row, [366, 377, 454]))
        check(sl == self.follow("map", mp, [186, 197, 259]), "slice agreement")
        item = self.pin("item", self.follow("row", row, [78, 605]))
        check(item == self.follow("visitor", visitor, [1598, 1917]), "receipt agreement")
        pair = self.pin("pair_iter", self.edge("snapshot", snapshot, 0x8e4))
        content = self.pin("content", self.follow("pair_iter", pair, [48, 61, 118]))
        check(self.edge("snapshot", snapshot, 0x5dc) in set(self.matches["content"])-{content},
              "ordinary Content drop is a distinct copy")
        error = self.pin("error", self.follow("reader", reader, [4509, 6114, 11682, 11945, 12093]))
        io = self.pin("io", self.edge("error", error, 30))
        check(self.edge("error", error, 12) == self.switch("error", error), "peer table")
        table = self.switch("result", START["result"])
        check(self.edge("error", error, 51) == alloc == self.follow("item", item, [28, 140, 221]) ==
              self.follow("pair_iter", pair, [96, 186]), "release slots")
        candidates = [p for p in self.matches["action"] if
                      {self.edge("action", p, i) for i in (309, 390, 453)} == {io}]
        action = self.pin("action", only(candidates, "I/O agreement on three error paths"))
        check(not self.matches["short_fmt"], "partial formatter")
        fmt = self.got("display")
        data = self.siblings(reader, unwrap)
        check(len(self.matches["formatter_twins"]) == 2, "formatter alternatives")
        twin_drops = []
        for a in self.matches["formatter_twins"]:
            drop = self.follow("formatter_twins", a, [116, 200])
            check(self.edge("formatter_twins", a, 81) == fmt and drop != action and
                  self.elf.fdes[drop]["end"]-drop == self.plan["action"]["size"],
                  "distinct cleanup for other monomorphizations")
            twin_drops.append(drop)
        roots = {
            "ring": {"slice": ([78, 94, 108], sl), "resume": ([116], resume), "panic": ([122], panic)},
            "result": {"row": ([5], row), "table": ([22], table), "io": ([40], io), "alloc": ([61], alloc)},
            "iter": {"content": ([46, 125], content), "alloc": ([84, 154], alloc),
                     "resume": ([162], resume), "panic": ([168], panic)},
            "custom": {"writer": ([62], data[62]), "display": ([81], fmt), "action": ([116, 200], action),
                       "literal": ([134], data[134]), "debug": ([141], data[141]), "location": ([148], data[148]),
                       "unwrap": ([164], unwrap), "alloc": ([192], alloc), "resume": ([208], resume),
                       "panic": ([214], panic)},
            "receipts": {"item": ([46, 93], item), "resume": ([106], resume), "panic": ([112], panic)}}
        blobs, root_fields, alternatives = {}, {}, []
        for key, start in START.items():
            assigned = {k: (sym, addr) for sym, (ks, addr) in roots[key].items() for k in ks}
            blobs[key], root_fields[key] = assemble(self.fn[key], start, assigned)
            for role, (ks, addr) in roots[key].items():
                if role not in ("slice", "item", "row", "io", "action", "content", "table"):
                    continue
                others = self.matches[role] if role != "table" else [self.edge("error", error, 12)]
                if role == "action":
                    others = others + twin_drops
                for substitute in sorted(set(others)-{addr}):
                    alt = dict(assigned)
                    for pos in ks:
                        alt[pos] = (role, substitute)
                    bad, _ = assemble(self.fn[key], start, alt)
                    alternatives.append(dict(key=key, role=role, offsets=ks, substitute=hex(substitute),
                                             bytes_at_fields=[bad[k:k+4].hex() for k in ks], sha256=sha(bad)))
        return blobs, dict(templates=self.plan, witnesses=self.witnesses, peer_bindings=self.peer_bindings,
                           metadata=self.meta, root_relocations=root_fields, alternatives=alternatives,
                           archive_pairs=self.src["matches"])
