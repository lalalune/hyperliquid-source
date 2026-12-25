"""Static placement. Receives only an image whose nine text bodies have been erased."""
from collections import defaultdict
from struct import iter_unpack, pack, unpack_from
from capture import (ANY, DEBUG, DISPLAY, LENGTH, SPAWN, TRACE, UTF, WRITE,
                     check, sha)


def one(values, what):
    vals = list(values)
    check(len(vals) == 1, f"{what} has {len(vals)} candidates")
    return vals[0]


def raw(rec):
    return bytes.fromhex(rec["raw"])


def naturally(items):
    return sorted(items, key=lambda key: tuple(map(int, key.split("."))))


def align(value, boundary):
    check(boundary > 0 and not (boundary & (boundary-1)), "valid alignment")
    return (value+boundary-1) & -boundary


def dynamic(elf, name):
    s = elf.secs[name]
    return elf.data[s["offset"]:s["offset"]+s["size"]]


def field_key(f):
    k, kind, add, ref, v, symbol = f
    return (ref or symbol, v, kind)


def signed(b, index):
    return unpack_from("<i", b, index)[0]


class Search:
    def __init__(self, elf, obj):
        self.elf = elf
        self.c, self.root = obj["content"], {int(k, 16): v for k, v in obj["roots"].items()}
        check(set(self.root) == set(LENGTH) and not set(LENGTH).intersection(elf.fdes), "roots hidden")
        self.rev = {key: a for a, key in self.root.items()}
        self.sizes = defaultdict(list)
        for a, f in sorted(elf.fdes.items()):
            self.sizes[f["end"]-a].append(a)
        self.relative, self.got, self.external = {}, defaultdict(list), defaultdict(list)
        dyn = list(elf._symtab(".dynsym", ".dynstr"))
        for a, info, add in iter_unpack("<QQq", dynamic(elf, ".rela.dyn")):
            if info == 8:
                self.relative[a] = add
                if self.in_range(".got", a, 8):
                    self.got[add].append(a)
            elif info & 0xffffffff == 6 and not add and self.in_range(".got", a, 8):
                self.external[dyn[info >> 32][0]].append(a)
        jump = one((a for a, info, add in iter_unpack("<QQq", dynamic(elf, ".rela.plt"))
                    if info & 0xffffffff == 7 and not add and dyn[info >> 32][0] == "_Unwind_Resume"),
                   "_Unwind_Resume import")
        plt, base = dynamic(elf, ".plt"), elf.secs[".plt"]["address"]
        self.plt = one((base+i for i in range(len(plt)-5) if plt[i:i+2] == b"\xff\x25" and
                        base+i+6+signed(plt, i+2) == jump), "PLT thunk")
        self.ro, self.rb = dynamic(elf, ".rodata"), elf.secs[".rodata"]["address"]
        self.rw, self.wb = dynamic(elf, ".data.rel.ro"), elf.secs[".data.rel.ro"]["address"]
        self.index = {a: {f[0]: f for f in self.c[key]["fields"]} for a, key in self.root.items()}
        self.need = {}
        for a, fields in self.index.items():
            for k, f in fields.items():
                self.need.setdefault(field_key(f), (a, k))
        self.peers, self.shared = defaultdict(list), defaultdict(list)
        self.notes, self.bound = {}, {}
        self.proofs = {}
        self.cache = {}

    def in_range(self, name, p, n):
        s = self.elf.secs[name]
        return s["address"] <= p and p+n <= s["address"] + s["size"]

    def slot(self, addr):
        return one(self.got[addr], f"RELATIVE GOT {addr:#x}")

    def pcrel(self, a, k, ad=-4):
        return a + k - ad + signed(self.elf.body(a+k, 4), 0)

    def shape(self, key):
        if key in self.cache:
            return self.cache[key]
        rec = self.c[key]
        n, found = rec["size"], []
        offsets = []
        for k, kind, ad, ref, v, symbol in rec["fields"]:
            if kind not in (2, 4, 9) or k < 0 or k > n-4:
                self.cache[key] = []
                return []
            offsets.append(k)
        for a in self.sizes[n]:
            buf = bytearray(self.elf.body(a, n))
            for k in offsets:
                buf[k:k+4] = bytes(4)
            if sha(buf) == rec["sha256"]:
                found.append(a)
        self.cache[key] = found
        return found

    def occurrences(self, b):
        check(b, "nonempty literal")
        out, i = [], -1
        while (i := self.ro.find(b, i+1)) >= 0:
            out.append(self.rb+i)
        return out

    def literal(self, key, v):
        sec = self.c[key]
        b = raw(sec)
        check(0 <= v < len(b) and not sec["fields"], "literal section")
        if sec["flags"] & 16:  # SHF_MERGE
            if sec["flags"] & 32:  # SHF_STRINGS
                return b[v:b.index(b"\0", v)+1]
            return b[v:v+sec["ent"]]
        return b[v:]

    def descriptor(self, key):
        rec = self.c[key]
        [(k, kind, ad, ref, v, sym)] = rec["fields"]
        b = raw(rec)
        check(k == 0 and kind == 1 and len(b) == 24 and not any(b[:8]), "24-byte Location/data")
        length = int.from_bytes(b[8:16], "little")
        lit = self.literal(ref, v+ad)
        check(length <= len(lit), "embedded payload length")
        sites = set(self.occurrences(lit[:length]))
        return sorted(a for a, d in self.relative.items() if d in sites and
                      self.in_range(".data.rel.ro", a, 24) and self.rw[a-self.wb:a-self.wb+24] == b)

    def merge(self, f):
        k, kind, ad, ref, v, s = f
        if kind != 2 or ad != -4 or ref not in self.c:
            return None
        rec = self.c[ref]
        if (rec["flags"] & 16) and rec["name"].startswith(".rodata") and not rec["fields"]:
            return (rec["flags"], rec["ent"], self.literal(ref, v))
        return None

    def index_peers(self):
        # A function whose own compiler section has siblings is never an anchor.
        merges = {self.merge(f) for entries in self.index.values() for f in entries.values()} - {None}
        for key in naturally(self.c):
            rec = self.c[key]
            if key in self.rev or "symbols" not in rec or rec["size"] < 32:
                continue
            observations = [(f, self.merge(f)) for f in rec["fields"]
                            if field_key(f) in self.need or self.merge(f) in merges]
            if not observations or len(self.shape(key)) != 1:
                continue
            [a] = self.shape(key)
            for f, merge in observations:
                k, kind, ad, ref, v, name = f
                d = self.pcrel(a, k, ad)
                row = dict(unit_section=key, address=hex(a), offset=k, address_of_field=hex(a+k),
                           operand=hex(d))
                if field_key(f) in self.need:
                    self.peers[field_key(f)].append(row)
                if merge in merges:
                    self.shared[merge].append(row)

    def first(self, a, k):
        return field_key(self.index[a][k])

    def bind(self, a, k, d, how, **details):
        x = self.first(a, k)
        check(x not in self.bound or self.bound[x] == d, f"conflict {a:#x}+{k}")
        self.bound[x] = d
        self.proofs[x] = dict(method=how, **details)

    def generic(self):
        self.index_peers()
        for x, (a, k) in self.need.items():
            ref, v, kind = x
            f = self.index[a][k]
            symbol = f[-1]
            if ref not in self.c:
                if kind == 9 and self.external[symbol]:
                    self.bind(a, k, one(self.external[symbol], symbol), "GLOB_DAT", name=symbol)
                elif kind == 4 and symbol == "_Unwind_Resume":
                    self.bind(a, k, self.plt, "JUMP_SLOT and PLT")
            else:
                sec = self.c[ref]
                sites, rule = [], None
                if ref in self.rev:
                    sites, rule = [self.rev[ref]+v], "own assigned section"
                elif "symbols" in sec:
                    sites = self.shape(ref)
                    if sec["size"]-4*len(sec["fields"]) < 12:
                        sites = []
                    else:
                        sites = [d+v for d in sites]
                    rule = "sole disjoint helper shape"
                elif sec["name"].startswith(".rodata") and not sec["fields"]:
                    sites = self.occurrences(self.literal(ref, v))
                    rule = "unique compiler payload"
                elif sec["name"].startswith(".data.rel.ro") and not v and sec["size"] == 24:
                    sites = self.descriptor(ref)
                    rule = "unique RELATIVE descriptor and payload"
                if len(sites) == 1:
                    [va] = sites
                    self.bind(a, k, self.slot(va) if kind == 9 else va, rule, start=hex(va))
            for records, how in ((self.peers[x], "same symbol in disjoint compiler section"),
                                 (self.shared[self.merge(f)], "shared merged literal in disjoint section")):
                if records:
                    dest = one({int(e["operand"], 16) for e in records}, f"unanimous {a:#x}+{k}")
                    if x in self.bound:
                        check(self.bound[x] == dest, f"peer conflict {a:#x}+{k}")
                    else:
                        self.bind(a, k, dest, how, example=records[0], observations=len(records))

    def dest(self, a, k):
        return self.bound[self.first(a, k)]

    def keys(self, key, prefix):
        unit = key.split(".")[0]+"."
        return naturally(k for k, rec in self.c.items() if k.startswith(unit) and rec["name"].startswith(prefix))

    def symbol(self, a, k):
        return self.first(a, k)[0]

    def table(self, key, omit=()):
        # Intersection of all independent function candidates, RELATIVE
        # cells and the entire fixed vtable header.
        rec = self.c[key]
        options = None
        for off, kind, delta, x, v, sym in rec["fields"]:
            check(kind == 1 and v == delta == 0 and x in self.c, "vtable object field")
            if off in omit:
                continue
            sites = set(self.shape(x))
            bases = {p-off for p, d in self.relative.items() if d in sites}
            options = bases if options is None else bases.intersection(options)
        check(options is not None, "some vtable anchors")
        return sorted(p for p in options if self.in_range(".data.rel.ro", p, rec["size"]) and
                      self.rw[p-self.wb:p-self.wb+rec["size"]] == raw(rec) and
                      {k for k in range(0, rec["size"], 8) if p+k in self.relative} ==
                      {f[0] for f in rec["fields"]})

    def run_sections(self, keys, choices, why):
        possible = []
        for first in choices[0]:
            base, addrs = first, []
            for key, sites in zip(keys, choices, strict=True):
                base = align(base, self.c[key]["align"])
                if base not in sites:
                    break
                addrs.append(base)
                base += self.c[key]["size"]
            if len(addrs) == len(keys):
                possible.append(addrs)
        self.notes[why] = dict(sections=keys, candidates=[list(map(hex, q)) for q in choices],
                               runs=[list(map(hex, r)) for r in possible])
        return possible

    def consecutive(self, keys, prefix):
        sections = self.keys(keys[0], prefix)
        i = sections.index(keys[0])
        check(sections[i:i+len(keys)] == keys, "consecutive "+prefix+" sections")

    def std_helpers(self):
        # Six byte io::Error Debug tail shim. The held-out Repr is identified by
        # its assigned entry alone, never by its first instruction.
        key = self.symbol(SPAWN, 8153)
        [(off, kind, ad, x, v, _)] = self.c[key]["fields"]
        check((off, kind, ad, x, v) == (2, 9, -4, self.root[DEBUG], 0), "Debug shim edge")
        slot = self.slot(DEBUG)
        candidates = self.shape(key)
        shim = one((a for a in candidates if self.pcrel(a, off) == slot), "Repr Debug thunk")
        self.bind(SPAWN, 8153, self.slot(shim), "tail reference to held-out Repr Debug",
                  shim=hex(shim), slot=hex(slot), same_shape=len(candidates))
        # Distinguish the integer assertion siblings by the concrete method at +24.
        key = self.symbol(SPAWN, 8323)
        [first, second] = self.c[key]["fields"]
        check(first[:3] == [34, 2, -4] and second[:3] == [49, 9, -4], "assertion structure")
        tables = self.table(first[3])
        callee = one(self.shape(second[3]), "assert_failed_inner")
        candidates = self.shape(key)
        choices = [d for d in candidates if self.pcrel(d, 34) in tables and
                   self.pcrel(d, 49) == self.slot(callee)]
        helper = one(choices, "assertion with usize table")
        self.bind(SPAWN, 8323, self.slot(helper), "assertion table and shared failure call",
                  helpers=list(map(hex, candidates)), helper=hex(helper), tables=list(map(hex, tables)),
                  table=hex(self.pcrel(helper, 34)), call=hex(callee))
        # 11 fixed bytes in the result cleanup, plus the complete drop edge.
        key = self.symbol(SPAWN, 8610)
        [(k, typ, ad, x, v, _)] = self.c[key]["fields"]
        check([k, typ, ad, x, v] == [10, 4, -4, self.symbol(SPAWN, 4716), 0], "drop identity")
        d = one(self.shape(key), "result cleanup")
        check(self.pcrel(d, k) == self.dest(SPAWN, 4716), "nested io::Error drop")
        self.bind(SPAWN, 8610, d, "small result cleanup and unique io drop",
                  tail=hex(self.pcrel(d, k)))
        # The assignment of this repeated Location is fixed by the previous descriptor.
        key = self.symbol(SPAWN, 6871)
        keys = self.keys(key, ".data.rel.ro.")
        prev = keys[keys.index(key)-1]
        pair = [prev, key]
        [first, second] = one(self.run_sections(pair, list(map(self.descriptor, pair)),
                                                "adjacent_locations"), "descriptor pair")
        self.bind(SPAWN, 6871, second, "descriptor after unique compiler Location", prior=hex(first))

    def constants(self):
        # Bound the merged constant range with independent, non-held-out
        # compiler references to this same ELF merge class.
        fields = defaultdict(list)
        for key in naturally(self.c):
            rec = self.c[key]
            if "symbols" not in rec or key in self.rev or rec["size"] < 32:
                continue
            for k, kind, add, ref, v, _ in rec["fields"]:
                if (kind != 2 or ref not in self.c or add != -4 or
                        self.c[ref]["name"] != ".rodata.cst4" or len(self.shape(key)) != 1):
                    continue
                [a] = self.shape(key)
                p = self.pcrel(a, k)
                b = self.literal(ref, v)
                check(self.ro[p-self.rb:p-self.rb+4] == b and p % 4 == 0, "merged anchor")
                fields[p].append((hex(a), k, key, b.hex()))
        lo, hi = min(fields), max(fields)
        self.notes["cst4"] = {hex(k): v for k, v in sorted(fields.items())}
        for k in (93, 203, 495):
            ref, v, _ = self.first(DEBUG, k)
            rec = self.c[ref]
            check(rec["name"] == ".rodata.cst4" and rec["flags"] & 16 and rec["ent"] == 4,
                  "4-byte merge family")
            sites = self.occurrences(self.literal(ref, v))
            d = one((q for q in sites if lo <= q <= hi and q % 4 == 0), "merged envelope")
            self.bind(DEBUG, k, d, "aligned cst4 among sibling references",
                      bounds=[hex(lo), hex(hi)], occurrences=len(sites))
        ref = self.symbol(ANY, 699)
        b = self.literal(ref, 0)
        sites = self.occurrences(b)
        alignment = self.c[ref]["align"]
        self.bind(ANY, 699, one((d for d in sites if not d % alignment), "aligned SIMD literal"),
                  "aligned merged SIMD constant", candidates=list(map(hex, sites)), alignment=alignment)

    def flags(self):
        # Local block only. The small link omits unrelated later .bss sections.
        start = self.symbol(SPAWN, 5275)
        sections = self.keys(start, ".bss.")
        first, enabled = sections.index(start), sections.index(self.symbol(TRACE, 26))
        subset = sections[first:enabled+2]
        check(subset[-3] == self.symbol(SPAWN, 4603) and "PREV_ALLOC_FAILURE" in self.c[subset[-1]]["name"],
              "two caches bounded by following allocation flag")
        anchor = self.dest(SPAWN, 5275)
        predicted = {}
        for key in subset:
            rec = self.c[key]
            anchor = align(anchor, rec["align"])
            predicted[key] = anchor
            check(self.in_range(".bss", anchor, rec["size"]), "bss placement")
            anchor += rec["size"]
        check(predicted[self.symbol(SPAWN, 6910)] == self.dest(SPAWN, 6910), "startup and env agreement")
        extra = defaultdict(list)
        for key, rec in sorted(self.c.items()):
            if "symbols" not in rec or key in self.rev or rec["size"] < 32:
                continue
            for k, kind, ad, x, v, _ in rec["fields"]:
                if x not in predicted or kind != 2 or len(self.shape(key)) != 1:
                    continue
                [a] = self.shape(key)
                check(self.pcrel(a, k, ad) == predicted[x]+v, "independent .bss field")
                extra[x].append([hex(a), k, ad, key])
        check(len(extra) >= 8 and subset[0] in extra and subset[-1] in extra and
              all(x not in extra for x in subset[-3:-1]), "two bracketed unobserved caches")
        self.notes["bss"] = [dict(section=key, address=hex(predicted[key]), observations=extra[key])
                             for key in subset]
        for a, k in ((SPAWN, 4603), (TRACE, 26)):
            self.bind(a, k, predicted[self.symbol(a, k)], "aligned .bss block with independent observations")

    def string_displays(self):
        # The 20-byte String Display shim occurs many times. Retain the
        # disjoint adjacent code owners and the order from each compiler unit.
        for a, k, count, tag in ((ANY, 818, 2, "anyhow_display"), (DISPLAY, 454, 3, "std_display")):
            first = self.symbol(a, k)
            seq = self.keys(first, ".text.")
            i = seq.index(first)
            keys = seq[i:i+count]
            addrs = one(self.run_sections(keys, list(map(self.shape, keys)), tag), tag)
            self.bind(a, k, addrs[0], "consecutive functions including unique following helper", run=tag)
        keys = [self.symbol(ANY, k) for k in (790, 775)]
        trim, replace = one(self.run_sections(keys, list(map(self.shape, keys)), "trim_replace"),
                            "adjacent trim_end_matches and replace_range")
        for k, d in ((790, trim), (775, replace)):
            self.bind(ANY, k, d, "only adjacent pair of the two emitted helper shapes")

    def literal_run(self, a, offsets, label, same=True):
        keys = [self.symbol(a, k) for k in offsets]
        check(all(self.c[key]["align"] == 1 and not self.c[key]["flags"] & 16 and
                  not self.c[key]["fields"] for key in keys), "ordered non-merge constants")
        if same:
            seq = [x for x in self.keys(keys[0], ".rodata.") if not self.c[x]["flags"] & 16]
            i = seq.index(keys[0])
            check(seq[i:i+len(keys)] == keys, "compiler literal order "+label)
        payload = b"".join(raw(self.c[key]) for key in keys)
        starts = self.occurrences(payload)
        self.notes[label] = dict(sections=keys, candidates=list(map(hex, starts)), payload=payload.hex())
        return starts

    def apply_literals(self, a, offsets, start, why):
        for k in offsets:
            key = self.symbol(a, k)
            b = raw(self.c[key])
            self.bind(a, k, start, "contiguous compiler literals", block=why,
                      copies=len(self.occurrences(b)))
            start += len(b)

    def anyhow(self):
        offsets = (954, 148, 289, 658, 724, 745, 929)
        name = "anyhow_literals"
        base = one(self.literal_run(ANY, offsets, name), name)
        self.apply_literals(ANY, offsets, base, name)
        # Distinct Location anchors on the two sides of the compiler table group.
        # The lower one is reached by the independently emitted iterator.
        ref = self.symbol(ANY, 230)
        [f] = [e for e in self.c[ref]["fields"] if e[1] == 2]
        first = self.pcrel(self.dest(ANY, 230), f[0], f[2])
        check(first in self.descriptor(f[3]), "iterator Location")
        keys = self.keys(f[3], ".data.rel.ro.")
        ks = keys[keys.index(f[3]):keys.index(self.symbol(ANY, 936))+1]
        it, writer, string, fmt, indent, fmt_path, fmt_path_2, err_path = ks
        check([writer, string, fmt, indent, fmt_path, err_path] ==
              [self.symbol(ANY, x) for x in (595, 968, 961, 359, 752, 936)], "descriptor order")
        check(first in self.descriptor(it), "lower alignment")
        candidates = [[first], self.table(writer, omit=(24, 32)), self.descriptor(string),
                      self.table(fmt), self.table(indent), self.descriptor(fmt_path),
                      self.descriptor(fmt_path_2), self.descriptor(err_path)]
        seq = one(self.run_sections(ks, candidates, "anyhow_tables"), "bracketed anyhow table run")
        check(seq[5] == self.dest(ANY, 752) and seq[7] == self.dest(ANY, 936), "upper anchors")
        for k, addr in zip((595, 968, 961, 359), seq[1:5], strict=True):
            self.bind(ANY, k, addr, "compiler descriptor sequence between disjoint Locations")
        # Explicit dissent. The two method bodies have a different helper call ABI
        # here. They are not used to select the address or claimed as matches.
        methods = []
        for k, kind, ad, x, v, sym in self.c[writer]["fields"]:
            method = self.relative[seq[1]+k]
            methods.append(dict(offset=k, target=hex(method), section=x, size=self.c[x]["size"],
                                target_size=self.elf.fdes[method]["end"]-method,
                                shape=method in self.shape(x)))
        check([r["offset"] for r in methods if not r["shape"]] == [24, 32], "retain both helpers")
        self.notes["write_method_controls"] = methods

    def utf8(self):
        # Two copies with distinct private data. Assign all three pairs by ELF
        # order and verify the other copy without reading the requested body.
        shape = self.root[UTF]
        sibling = one(self.shape(shape), "one additional complete formatter section")
        entries = sorted((UTF, sibling))
        offsets = (34, 63, 103)
        literals = self.literal_run(UTF, offsets, "utf8_literals")
        tables = [self.symbol(UTF, k) for k in (70, 110)]
        self.consecutive(tables, ".data.rel.ro.")
        pairs = self.run_sections(tables, list(map(self.table, tables)), "utf8_tables")
        check(len(pairs) == len(literals) == len(entries) == 2, "UTF-8 two-copy census")
        # The independent incoming trait cells order these same two formatters.
        cells = [one((p for p, d in self.relative.items() if d == a and self.in_range(
            ".data.rel.ro", p-24, 32)), "unique incoming table slot") for a in entries]
        check(cells == sorted(cells), "consistent incoming table order")
        widths = [len(raw(self.c[self.symbol(UTF, off)])) for off in offsets]
        predictions = []
        for a, cell, base, pair in zip(entries, cells, literals, pairs, strict=True):
            ds = [base, base+widths[0], pair[0], base+sum(widths[:2]), pair[1]]
            methods = [self.relative[p+24] for p in pair]
            # The incoming Debug cell, helper addresses and the two outgoing
            # method pointers all exhibit the same order, independently of text.
            predictions.append(dict(address=hex(a), incoming=hex(cell), data=list(map(hex, ds)),
                                    methods=list(map(hex, methods))))
            if a == UTF:
                for k, dest in zip((34, 63, 70, 103, 110), ds, strict=True):
                    self.bind(a, k, dest, "paired formatter, literals and vtables in section order")
            else:
                check([self.pcrel(a, k) for k in (34, 63, 70, 103, 110)] == ds,
                      "all five disjoint sibling operands")
        check(all(self.relative[p+24] < self.relative[q+24] for p, q in zip(*pairs, strict=True)),
              "UTF-8 ordered outgoing methods")
        self.notes["utf8_pairs"] = predictions

    def jump(self, a, off):
        # Each compiler cell is PC32 against the function section. These
        # comparisons use its assigned base and local offsets, not the body.
        rec = self.c[self.symbol(a, off)]
        check(rec["size"] == 16 and raw(rec) == bytes(16), "four relative jump cells")
        times = []
        for k, kind, ad, x, v, _ in rec["fields"]:
            check(x == self.root[a] and not v and kind == 2 and k == 4*len(times)
                  and 0 <= ad-k < LENGTH[a], "local arm")
            times.append(ad-k)
        check(len(times) == 4, "four arms")
        def fits(q):
            return all(signed(self.ro, q+4*j) == a+delta-(self.rb+q)
                       for j, delta in enumerate(times))
        choices = [self.rb+i for i in range(0, len(self.ro)-15, 4) if fits(i)]
        self.bind(a, off, one(choices, "four local arms"), "PC32 cells to compiler-local arms",
                  arm_offsets=times)

    def error_tables(self):
        offsets = (177, 132, 54, 628, 705)
        name = "debug_literals"
        self.apply_literals(DEBUG, offsets, one(self.literal_run(DEBUG, offsets, name), name), name)
        for a, off in ((DEBUG, 31), (DISPLAY, 29)):
            self.jump(a, off)
        keys = [self.symbol(DEBUG, k) for k in (100, 977, 139, 712)]
        self.consecutive(keys, ".data.rel.ro.")
        vtables = one(self.run_sections(keys, list(map(self.table, keys)), "debug_tables"),
                      "four ordered Debug tables")
        for k, d in zip((100, 977, 139, 712), vtables, strict=True):
            self.bind(DEBUG, k, d, "four consecutive typed Debug tables")
        self.bind(DEBUG, 210, one(self.table(self.symbol(DEBUG, 210)), "i32 table"),
                  "full table with matching i32 Debug method")
        # Display lengths, 42 PC32 string offsets and Debug lengths appear
        # consecutively. The absolute Debug table follows a separate Location.
        q = self.symbol(DISPLAY, 285)
        seq = [q, self.symbol(DISPLAY, 296), self.symbol(DEBUG, 562)]
        self.consecutive(seq, ".rodata.")
        pos = self.dest(DISPLAY, 285)
        relative = pos+self.c[q]["size"]
        debug = relative+self.c[seq[1]]["size"]
        check(self.c[q]["size"] == self.c[seq[-1]]["size"] == 42*8 and
              self.c[seq[1]]["size"] == 42*4, "ErrorKind sizes")
        check(self.ro[debug-self.rb:debug-self.rb+336] == raw(self.c[seq[-1]]),
              "adjacent Debug lengths")
        absolute_key = self.symbol(DEBUG, 573)
        location = self.symbol(WRITE, 614)
        self.consecutive([location, absolute_key], ".data.rel.ro.")
        absolute = self.dest(WRITE, 614)+self.c[location]["size"]
        check(self.rw[absolute-self.wb:absolute-self.wb+336] == raw(self.c[absolute_key]),
              "absolute ErrorKind table")
        check(raw(self.c[seq[1]]) == bytes(168), "relative table zeros")
        for label, table, lengths, base, size in (("display", seq[1], q, relative, 4),
                                                 ("debug", absolute_key, seq[-1], absolute, 8)):
            payloads, records = [], []
            sizes = list(iter_unpack("<Q", raw(self.c[lengths])))
            for off, typ, ad, x, v, _ in self.c[table]["fields"]:
                index = len(payloads)
                check(off == index*size and typ == (1 if size == 8 else 2), "complete table")
                n, = sizes[index]
                literal = self.literal(x, v+ad-(off if size == 4 else 0))
                check(literal in (literal[:n], literal[:n]+b"\x00") and len(literal) >= n,
                      "compiler ErrorKind payload")
                d = self.relative[base+off] if size == 8 else base+signed(self.ro, base-self.rb+off)
                check(self.in_range(".rodata", d, n) and self.ro[d-self.rb:d-self.rb+n] == literal[:n],
                      "every ErrorKind value")
                payloads.append(literal[:n])
                records.append([off, hex(d), literal[:n].decode()])
            check(len(payloads) == 42, "ErrorKind population")
            row = dict(base=hex(base), cells=records,
                       length_copies=list(map(hex, self.occurrences(raw(self.c[lengths])))))
            if size == 8:
                def fit(p):
                    for off, b in enumerate(payloads):
                        d = self.relative.get(p+8*off)
                        if d is None or self.ro[d-self.rb:d-self.rb+len(b)] != b:
                            return False
                    return True
                alts = sorted(p for p in self.relative if fit(p))
                check(base in alts, "all equivalent pointer tables")
                row["absolute_copies"] = list(map(hex, alts))
            self.notes[label+"_error_kind"] = row
        self.bind(DISPLAY, 296, relative, "42 label offsets after unique Display lengths")
        self.bind(DEBUG, 562, debug, "Debug lengths after complete Display label offsets")
        self.bind(DEBUG, 573, absolute, "42 label pointers after independent write Location")

    def run(self):
        self.generic()
        self.std_helpers()
        self.constants()
        self.flags()
        self.string_displays()
        self.anyhow()
        self.utf8()
        self.error_tables()
        check(self.need.keys() == self.bound.keys() and len(self.bound) == 183, "all symbol values")
        output, fields, proof = {}, {}, {}
        for a, rec in self.index.items():
            b = bytearray(raw(self.c[self.root[a]]))
            occupied = set()
            result = fields[hex(a)] = []
            for k, f in rec.items():
                _, kind, ad, ref, v, sym = f
                check(kind in (2, 4, 9) and 0 <= k <= len(b)-4 and not any(b[k:k+4]) and
                      not occupied.intersection(range(k, k+4)), "unmodified compiler field")
                occupied.update(range(k, k+4))
                dest = self.dest(a, k)
                value = dest+ad-a-k
                b[k:k+4] = pack("<i", value)
                key = self.first(a, k)
                item = self.need[key]
                anchor = f"{item[0]:#x}+{item[1]}"
                proof[anchor] = self.proofs[key]
                result.append(dict(offset=k, kind=kind, addend=ad, destination=hex(dest),
                                   displacement=value, symbol=sym, reference=anchor))
            output[a] = bytes(b)
        return output, dict(notes=self.notes, bindings=proof, fields=fields)
