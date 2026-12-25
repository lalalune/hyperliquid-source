"""Re-place 30 RE-009 #3910 dependency windows from Rust compiler records.

Prediction has no access to the held machine code. Other FDEs, dynamic
relocations and data remain in the same #115 address space. No claims on
SSAs, helper implementations, constants, tables or exception metadata.
"""
import argparse
from collections import defaultdict
from functools import cache
import hashlib
import json
from pathlib import Path
import re
import struct
import sys

import capstone


HERE = Path(__file__).resolve().parent
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
MD.detail = True


def one(items):
    values = list(items)
    if len(values) != 1:
        raise ValueError(f"expected one choice, found {len(values)}: {values[:20]}")
    return values[0]


def agree(items):
    return one(set(items))


def near(addr, options):
    a, b, *_ = sorted(options, key=lambda t: abs(t - addr))
    assert abs(a - addr) < abs(b - addr)
    return a


def read_json(path):
    return json.loads(path.read_text())


def sha(data):
    return hashlib.sha256(data).hexdigest()


def source(root, spec, n):
    body = (root / spec["path"]).read_bytes()
    if spec["encoding"] == "hex":
        body = bytes.fromhex(body.decode())
    else:
        assert spec["encoding"] == "binary"
    body = body[spec["offset"]:spec["offset"] + n]
    assert len(body) == n == spec.get("length", n)
    assert sha(body) == spec["body_sha256"]
    return body


def layout(fields):
    return [(k["offset"], k.get("width", 4), k.get("kind", k.get("type")), k["addend"])
            for k in fields]


def templates(root, inputs):
    """Only source bytes and ELF offsets/kinds/addends; no destination hints."""
    raw = []
    for i, w in enumerate(inputs):
        src = source(root, w["source"], w["end"] - w["start"])
        end = 0
        for off, width, kind, addend in layout(w["fields"]):
            assert width == 4 and kind in (2, 4, 9)
            assert addend == (3428 if i == 29 and off == 0xd6 else -4)
            assert end <= off <= len(src) - 4
            end = off + 4
            # Final two independent linked probes contain their own displacements.
            assert i in (28, 29) or src[off:end] == bytes(4)
        raw.append(src)
    assert len(inputs) == 30 and sum(map(len, raw)) == 8346
    assert sum(len(w["fields"]) for w in inputs) == 221
    return raw


def unlinked(text, fields):
    b = bytearray(text)
    for field in fields:
        off = field["offset"]
        b[off:off+4] = bytes(4)
    return bytes(b)


def place(w, template, values):
    out = bytearray(unlinked(template, w["fields"]))
    for field, value in zip(w["fields"], values, strict=True):
        off, addend = field["offset"], field["addend"]
        # Here value is the effective address. The only non -4 addend
        # refers to an item inside a section in the original linked probe.
        symbol = value - addend - 4
        disp = symbol + addend - (w["start"] + off)
        struct.pack_into("<i", out, off, disp)
    return bytes(out)


def instructions(text, a):
    result = {}
    end = a
    for ins in MD.disasm(text, a):
        end = ins.address + ins.size
        if "rip" in ins.op_str:
            assert struct.unpack_from('<i', ins.bytes, ins.disp_offset)[0] == ins.disp
            offset = ins.address - a + ins.disp_offset
            result[ins.address-a] = (ins.mnemonic, end + ins.disp, offset)
        elif ins.mnemonic in ("call", "jmp") and ins.size == 5 and ins.op_str.startswith("0x"):
            result[ins.address-a] = (ins.mnemonic, int(ins.op_str, 16), ins.address-a+1)
    return result


class Resolver:
    def __init__(self, root, image, inputs, raw):
        self.image = image
        self.w = inputs
        self.addr = [w["start"] for w in inputs]
        self.raw = raw
        self.fields = [w["fields"] for w in inputs]
        self.got = image.got
        self.fdes = defaultdict(list)
        self.log = {}
        self.edges = {}
        self.controls = {}
        self.fresh = defaultdict(list)
        for row in read_json(HERE / "fresh.json"):
            self.fresh[len(row["text"]) // 2].append(row)
        packets = root / "research/work-items"
        self.hub = read_json(packets / "RE-009-i3910-hub-link/compiler.json")["templates"]
        self.props = read_json(packets / "RE-009-i3910-props-link/objects.json")["functions"]
        for a, f in sorted(image.frames.items()):
            if not any(a < w["end"] and f["end"] > w["start"] for w in inputs):
                self.fdes[f["end"] - a].append(a)
        self.d = {}

    def text(self, a):
        assert a not in self.addr
        return self.image.read(".text", a, self.size(a))

    def size(self, a):
        return self.image.frames[a]["end"] - a

    def ro(self, a, n):
        return self.image.read(".rodata", a, n)

    def relro(self, a, n):
        return self.image.read(".data.rel.ro", a, n)

    def in_section(self, a, section):
        s = self.image.sections[section]
        return s["address"] <= a < s["address"] + s["size"]

    @cache
    def decode(self, a):
        return instructions(self.text(a), a)

    def edge(self, a, off, op="call"):
        ins, value, field = self.decode(a)[off]
        assert ins == op, (hex(a), hex(off), ins, op)
        self.edges[f"{a:#x}+{off:#x}"] = [op, field, value]
        return value

    def slots(self, a):
        return [p for p, d in self.got.items() if d == a and self.in_section(p, ".got")]

    def slot(self, a):
        return one(self.slots(a))

    def refs(self, a, fields):
        byfield = {off: dst for _, dst, off in self.decode(a).values()}
        return [byfield[f["offset"]] for f in fields]

    def matches(self, text, fields):
        b = unlinked(text, fields)
        return [a for a in self.fdes[len(text)] if unlinked(self.text(a), fields) == b]

    def twins(self, i):
        peers = self.matches(self.raw[i], self.fields[i])
        self.log[f"qualified_peers_{i}"] = peers
        return peers

    def variants(self, a):
        # Used only for disjoint helpers. Include PLT and RIP data fields.
        fields = [dict(offset=off) for _, value, off in self.decode(a).values()
                  if not a <= value < a+self.size(a)]
        peers = self.matches(self.text(a), fields)
        self.log[f"helper_peers_{a:#x}"] = peers
        return peers

    def object_matches(self, obj):
        return self.matches(bytes.fromhex(obj.get("raw", obj.get("text"))), obj["fields"])

    def common(self):
        # Disjoint runtime anchors from compiler and allocator rows, individually
        # checked against their source labels and target hashes at final audit.
        self.runtime = {
            "_rjem_malloc": 0x6355830, "_rjem_sdallocx": 0x635de30,
            "_rjem_realloc": 0x635a7a0, "panic_in_cleanup": 0x1680cab,
            "handle_alloc_error": 0x141e251, "handle_error": 0x141e264,
        }
        self.log["runtime"] = self.runtime
        self.malloc, self.free, self.realloc, self.panic, self.oom, self.err = [
            self.slot(a) for a in self.runtime.values()]
        imports = defaultdict(list)
        for a, info, add in self.image.relas(".rela.dyn"):
            if info & 0xffffffff == 6 and not add and self.in_section(a, ".got"):
                name = self.image.symbol(info >> 32, True)[0]
                imports[name].append(a)
        self.copy, self.move, self.cmp = [one(imports[k]) for k in ("memcpy", "memmove", "memcmp")]
        p = self.image.sections[".plt"]
        code = self.image.read(".plt", p["address"], p["size"])
        u = [t.start() for t in re.finditer(b"\xff\x25", code)
             if self.image.imports.get(p["address"] + t.start() + 6
                                       + struct.unpack_from("<i", code, t.start()+2)[0])
             == "_Unwind_Resume"]
        self.unwind = p["address"] + one(u)
        self.log["imports"] = dict(memcpy=self.copy, memmove=self.move, memcmp=self.cmp,
                                   unwind_plt=self.unwind)
        for i, count in [(7, 30), (13, 7), (21, 17), (22, 7), (24, 7), (25, 7)]:
            peers = self.twins(i)
            assert len(peers) == count
            self.d[i] = list(agree(tuple(self.refs(a, self.fields[i])) for a in peers))
        assert self.d[7][1:] == [self.free, self.free, self.unwind]
        assert self.d[13][0] == self.free
        self.reader = self.d[13][1]
        assert self.d[22] == self.d[24] == self.d[25]

    def archive(self):
        e, a, g = self.edge, self.addr, self.got
        rp, ro, pp, po = [g[base + off] for base in (0x64494c0, 0x6449510) for off in (0, 24)]
        self.log["archive_tables"] = [rp, ro, pp, po]
        cell, stage = 0x2ab7290, 0x2b316b0
        assert e(rp, 0x38c) == a[1] and e(rp, 0x54a) == a[5]
        assert e(pp, 0x347) == e(pp, 0x454) == e(pp, 0x4e1) == e(po, 0x164) == a[2]
        assert e(cell, 0x24) == e(cell, 0x77) == a[2]
        assert e(stage, 0xb0) == e(ro, 0x6d) == a[6]
        assert e(stage, 0x11b) == e(ro, 0xcf) == a[4]
        assert e(rp, 0x282) == e(pp, 0x297) == e(stage, 0xa1) == self.reader
        point = e(po, 0xc1)
        assert point == e(pp, 0x508) and self.size(point) == 792
        sched = e(cell, 0x1a)
        assert sched == e(cell, 0x62, "jmp") == e(cell, 0xa3)
        trailer = e(cell, 0xbe)
        assert self.size(trailer) == 111
        # The core-stage compiler section referenced by Cell is distinct from
        # the saved stage: same length, opposite cleanup order.
        assert self.w[3]["end"] == a[2] and self.size(a[3]) == self.size(a[4]) == 80
        assert "CoreStage" in self.fields[1][5]["symbol"]
        assert not self.twins(3)
        p, f, u, r = self.panic, self.free, self.unwind, self.reader
        self.d[1] = [sched, f, r, a[6], sched, a[3], p, trailer, p, sched, u, p]
        self.d[2] = [f, f, r, point, f, u]
        self.d[3] = [f, r, a[6]]
        self.d[4] = [a[6], f, r]
        row = agree(e(base, off) for base, offsets in [
            (0x2a0acc0, (0x460, 0x62f)), (0x29f33e0, (0x30, 0x90)),
            (0x2de8f90, (0x90, 0x10f))] for off in offsets)
        assert self.size(row) == 555 and struct.pack("<I", 0x3e0) in self.text(0x29f33e0)
        admission = 0x231bc30
        pair = agree(e(base, off) for base, offsets in [
            (admission, (0x110, 0x1cf)), (0x2827640, (0x40, 0x8f))] for off in offsets)
        assert self.size(pair) == 696 and struct.pack("<I", 0x3e8) in self.text(admission)
        assert e(admission, 0x193) == e(admission, 0x1ef) == a[11]
        assert e(admission, 0x1e7) == a[12]
        for i, child, stride in [(5, row, 0x3e0), (6, row, 0x3e0),
                                 (11, pair, 0x3e8), (12, row, 0x3e0)]:
            assert struct.pack("<I", stride) in self.raw[i]
            self.d[i] = [child, f, child, f, u, p]
        self.controls["pair_without_tag"] = (11, self.d[12])
        parent = 0x22b6070
        assert e(parent, 0x119) == a[26]
        drop = e(parent, 0x16e)
        assert drop == e(parent, 0x192)
        self.d[26] = [self.copy, drop, drop, u, p]
        self.d[27] = [self.cmp]
        self.d[28] = [self.err, self.malloc, self.copy, self.err]

    def locate_data(self):
        # Enumerate candidate constants and cold guards before searching
        # non-held code for operands naming those candidates.
        message = b"failed to write the buffered data"
        zero = []
        for p, val in self.got.items():
            if (self.in_section(p, ".data.rel.ro") and self.in_section(val, ".rodata")
                    and self.ro(val, len(message)) == message
                    and self.relro(p+8, 16) == struct.pack("<QQ", len(message), 23)):
                zero.append(p)
        guard_obj = one(self.fresh[128])
        guards = self.object_matches(guard_obj)
        assert len(guards) == 43 and len(zero) == 10
        assert [f["symbol"] for f in guard_obj["fields"]] == ["memmove", "memcpy"]
        guards = [a for a in guards if self.refs(a, guard_obj["fields"]) == [self.move, self.copy]]
        self.log["guard_candidates"] = guards
        self.log["write_zero_candidates"] = zero
        cleanup = self.variants(self.edge(one(self.twins(20)), 0x18f))
        inner = (self.w[9]["end"] + 15) & ~15
        insert = self.edge(inner, 0x135)
        small = self.variants((insert + self.size(insert) + 15) & ~15)
        wanted = set(guards + zero + cleanup + small + self.addr[14:18])
        sites = {a: [] for a in sorted(wanted)}
        sec = self.image.sections[".text"]
        base = sec["address"]
        code = self.image.read(".text", base, sec["size"])
        # This is an absence test for ordinary direct branches/RIP LEAs,
        # not an exhaustive model of indirect references. Overlap scans
        # intentionally retain false positives, which can only reject a choice.
        for match in re.finditer(rb"(?=[\xe8\xe9]|[\x48\x4c]\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d])", code):
            pos = match.start()
            off = pos + (1 if code[pos] in (0xe8, 0xe9) else 3)
            if off + 4 > len(code):
                continue
            dest = base + off + 4 + struct.unpack_from("<i", code, off)[0]
            if dest in sites:
                sites[dest].append(base + pos)
        self.log["outside_static_operand_sites"] = {hex(a): s for a, s in sites.items()}
        self.sites = sites
        guard = one(a for a in guards if not sites[a])
        unused = one(a for a in zero if not sites[a])
        self.cleanup = one(a for a in cleanup if not sites[a])
        self.small = one(a for a in small if not sites[a])
        self.peerless_set = one(a for a in self.addr[14:18] if not sites[a])
        shrink = one(self.fresh[327])
        assert bytes.fromhex(shrink["text"]) == self.raw[10]
        assert layout(shrink["fields"]) == layout(self.fields[10])
        assert shrink["fields"][6]["symbol"] in guard_obj["section"]
        self.d[10] = [self.copy, self.copy, self.move, self.realloc,
                      self.err, self.free, guard, self.unwind]
        self.controls["already_called_guard"] = (10, self.d[10][:-2] +
                                                [next(a for a in guards if sites[a]), self.unwind])
        e, drop = self.edge, 0x141b0e0
        update = e(drop, 0x2e, "mov")
        assert e(drop, 0x94) == self.move
        writer, index = e(drop, 0xb1, "lea"), e(drop, 0xc9, "lea")
        self.location(writer, "std/src/io/buffered/bufwriter.rs", 211, 29)
        self.location(index, "core/src/slice/index.rs", 1020, 51)
        bounds = e(drop, 0xc1)
        assert e(drop, 0xd5) == bounds
        bg = e(drop, 0xeb)
        assert e(drop, 0xf4) == self.unwind and e(drop, 0xf9) == self.panic
        self.runtime.update({"Hasher6update": self.got[update], "slice_index_fail": self.got[bounds],
                             "bufwriter": self.got[bg]})
        self.d[29] = [update, self.move, unused, self.move, self.copy, update, writer,
                      bounds, index, bounds, index, bounds, bg, self.unwind, self.panic]
        alt = self.d[29].copy()
        alt[2] = next(a for a in zero if sites[a])
        self.controls["referenced_write_zero"] = (29, alt)

    def location(self, p, path, line, col):
        path = ("/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/" + path).encode()
        assert self.ro(self.got[p], len(path)) == path
        assert self.relro(p+8, 16) == struct.pack("<QII", len(path), line, col)

    def concat(self):
        # Registered unlinked concat is 392 bytes. The fresh 406-byte build
        # corroborates the panic location and symbol, not the whole template.
        fresh = one(self.fresh[406])
        assert self.raw[8] != bytes.fromhex(fresh["text"])
        groups = []
        for base, off, r, s in [(0x231e120, 0x98, 0x1db, 0x271),
                                (0x231e880, 0xf8, 0x240, 0x2a7),
                                (0x231eb90, 0xf8, 0x241, 0x320),
                                (0x231ef30, 0xf8, 0x240, 0x2a7),
                                (0x231f240, 0xf8, 0x241, 0x320)]:
            loc = self.edge(base, off, "lea")
            panic = self.edge(base, off+7)
            reserve = self.edge(base, r)
            assert reserve == self.edge(base, s)
            groups.append((loc, panic, reserve))
        loc, panic, reserve = agree(groups)
        self.location(loc, "core/src/iter/traits/accum.rs", 204, 1)
        pos = fresh["location"]
        assert self.relro(loc, 24) == bytes.fromhex(pos["record"])
        path = pos["path"].encode()
        assert self.ro(self.got[loc], len(path)-1) == path[:-1]
        self.runtime.update({"overflow_panic": self.got[panic], "do_reserve_and_handle": reserve})
        self.d[8] = [self.err, self.malloc, self.err, reserve, self.copy, loc, panic,
                     self.free, self.unwind]
        self.log["concat_alternate_size"] = 406

    def properties(self):
        obj, e = self.props, self.edge
        root = obj["rocks08:12"]
        assert bytes.fromhex(root["text"]) == self.raw[9]
        assert layout(root["fields"]) == layout(self.fields[9])
        sections = [f.get("section") for f in root["fields"]]
        assert [s for s in sections if s] == [
            "rocks04:58", "rocks00:43", "rocks04:44", "rocks06:8",
            "rocks11:15", "rocks08:29", "rocks08:29"]
        # The adjacent 376-byte collector shares the inner pair. Its call
        # targets are the next CGU sections after the desired specializations.
        def matched(name):
            group = self.object_matches(obj[name])
            self.log[name] = group
            return group

        def aligned(a):
            return (a + self.size(a) + 15) & ~15

        inner = aligned(self.addr[9])
        assert inner in matched("rocks08:15")
        release = e(inner, 0x16b)
        assert release == aligned(inner) and release in matched("rocks08:21")
        vec_drop = aligned(release)
        twins = matched("rocks08:29")
        assert vec_drop in twins
        drift = one(t for t in self.fdes[335] if aligned(t) == self.got[e(inner, 0x156)])
        other = e(drift, 0x13c)
        assert other in twins and other != vec_drop
        bulk = one(matched("rocks00:43"))
        drop = one(matched("rocks04:44"))
        assert self.size(drift) == 335 and e(drift, 0xd9) == drop and e(drift, 0x13c) == other
        assert aligned(drift) == self.got[e(inner, 0x156)]
        assert aligned(drift) in matched("rocks11:18")
        small = e(inner, 0x135)
        assert small in matched("rocks06:9") and aligned(small) == self.small
        after = e(inner, 0x16)
        assert after in matched("rocks04:61")
        vec = one(a for a in self.fdes[233] if aligned(a) == after)
        assert e(e(vec, 0x9b), 0x1d7) == inner
        self.d[9] = [vec, self.malloc, bulk, drop, self.free, self.small, self.oom,
                     self.slot(drift), vec_drop, self.panic, self.free, self.unwind,
                     vec_drop, self.unwind, self.panic]
        alt = self.d[9].copy()
        alt[8] = alt[12] = other
        self.controls["sorter_cleanup_for_collector"] = (9, alt)

    def system(self):
        e, base = self.edge, 0x3fbb420
        assert e(base, 0x65) == e(e(base, 0x244), 7) == self.addr[20]
        old = self.refs(one(self.twins(20)), self.fields[20])
        self.controls["other_system_cleanup"] = (20, old)
        local = self.cleanup
        assert self.size(local) == 279 and local != old[7]
        group = old.copy()
        for idx, off in [(0, 0xc), (3, 0xba), (5, 0xdc)]:
            child = e(local, off)
            assert child in self.variants(old[idx])
            group[idx] = child
        group[7] = local
        assert e(group[3], 0xac) == group[5]
        assert group[1] == group[2] == group[6] == self.free
        assert group[4] == group[9] == group[10] == self.panic and group[8] == self.unwind
        self.d[20] = group

    def maps(self):
        e = self.edge
        assert self.raw[0] == self.raw[18] == self.raw[23]
        assert bytes.fromhex(self.hub["collector"]["raw"]) == self.raw[0]
        core = one(self.twins(0))
        assert core == one(self.twins(18)) == one(self.twins(23))
        vectors = self.object_matches(self.hub["vector"])
        bulks = self.object_matches(self.hub["bulk"])
        assert len(vectors) == 11 and len(bulks) == 4
        release = {a: e(a, 0x31, "mov") for a in vectors}
        release.update({a: e(a, 0x120) for a in bulks})
        self.log["arc_by_drop_or_bulk"] = {hex(a): v for a, v in release.items()}
        directory = release[e(core, 0x14a)]
        assert {directory, self.reader} == set(release.values())
        assert directory != self.reader and directory == release[e(core, 0xb5)]
        assert e(core, 0x14a) == e(core, 0x15f)
        # Both non-held collectors identify the same 118-byte insertion routine
        # shape. There are three copies for the three code neighborhoods.
        inserts = self.variants(e(core, 0x116))
        single = 0x38b3ad0
        assert e(single, 0x3ae) in inserts and len(inserts) == 3
        assert release[e(single, 0x1d3)] == release[e(single, 0x404)] == self.reader
        # Partition the 298-byte driftsorts by their actual 240-byte cleanup.
        # Within each class, withhold the slot used by the *different* caller
        # family (two directories or the single-db constructor).
        sorters = defaultdict(list)
        for t in self.fdes[298]:
            if self.text(t)[0x117] != 0xe8:
                continue
            edge = self.decode(t).get(0x117)
            if edge and edge[1] in vectors:
                sorters[release[e(t, 0x117)]].append(self.slot(t))
        array_sort, single_sort = e(core, 0x137), e(single, 0x3f1)
        assert array_sort in sorters[directory] and single_sort in sorters[self.reader]
        self.log["sorter_slots"] = {hex(k): v for k, v in sorters.items()}
        option_sort = one(s for s in sorters[directory] if s != array_sort)
        db_sort = one(s for s in sorters[self.reader] if s != single_sort)
        # Distinguish two otherwise interchangeable EVM option builders by
        # their calling convention and neighborhood, not by their callers' bytes.
        cells = [a for n in (273, 288) for a in self.fdes[n]
                 if b"\x80\xfd\x03" in self.text(a)[:36]]
        assert len(cells) == 2
        x, y = sorted(cells, key=self.size)
        assert e(x, 0x76, "mov") == e(y, 0x6b, "mov")
        assert e(x, 0x9e) == e(y, 0x93)
        assert release[e(x, 0xfe)] == release[e(y, 0x10d)] == directory
        for i, caller in [(18, 0x57c42d0), (23, 0x2bacad0)]:
            assert e(caller, 0x88) == self.addr[i]
            assert self.text(caller)[0x83:0x88] == bytes.fromhex("ba02000000")
        assert e(0x4e33ef0, 0x12d) == self.addr[0]
        db_builder = one(a for a in self.fdes[237] if self.text(a)[0x9f] == 0xe8
                         and self.decode(a).get(0x9f, (None, None))[1] in self.fdes[451])
        assert release[e(db_builder, 0xda)] == self.reader
        assert self.size(e(e(db_builder, 0x9f), 0x8e)) == 2948
        for i in [0, 18, 23]:
            at = self.addr[i]
            arc = self.reader if i == 0 else directory
            vec = near(at, [a for a in vectors if release[a] == arc])
            bulk = near(at, [a for a in bulks if release[a] == arc])
            small = near(at, inserts)
            spec = db_builder if i == 0 else near(at, cells)
            slot = db_sort if i == 0 else option_sort
            self.d[i] = [spec, self.malloc, bulk, self.free, small, self.oom, slot, vec,
                         self.panic, vec, self.unwind, self.panic]
        alt = self.d[18].copy()
        alt[6] = array_sort
        self.controls["two_directory_sort_for_evm_option"] = (18, alt)

    def debug(self):
        e, a = self.edge, self.addr
        # Two disjoint log sites and their formatting adapters.
        for idx, site, arg, msg, name, offsets in [
                (14, 0x2e11b00, 0x123d, 0x124c, b"affected_validators", [0x85]),
                (16, 0x2e098e0, 0x2ba8, 0x2bb7, b"request_reasons", [0x118, 0x236])]:
            string = e(site, msg, "lea")
            assert name in self.ro(string, 128).split(b"\0", 1)[0]
            fmt = e(e(site, arg, "lea"), 0x17, "lea")
            assert all(e(fmt, off) == a[idx] for off in offsets)
        # Matching UserState debug fields. First vtable reaches #15 directly.
        # The other reaches #19, whose sole local DebugSet with no outside
        # direct caller is #17. Both sets use the same 8-byte-key drop layout.
        book = []
        for site in [0x241f4f0, 0x5941020]:
            assert self.ro(e(site, 0x41, "lea"), 15) == b"book_order_keys"
            table = e(site, 0x48, "lea")
            assert self.relro(table+8, 16) == struct.pack("<QQ", 24, 8)
            drop = e(self.got[table], 0, "jmp")
            assert self.size(drop) == 730 and b"\x41\xbf\x68\0\0\0" in self.text(drop)[:52]
            book.append(self.got[table+24])
        assert e(book[0], 0x85) == a[15] and book[1] == a[19] and self.peerless_set == a[17]
        wrappers = self.twins(19)
        assert len(wrappers) == 6 and book[0] in wrappers
        left, right = agree((o[0], o[2]) for o in (self.refs(t, self.fields[19]) for t in wrappers))
        assert self.ro(left, 1) == b"{" and self.ro(right, 1) == b"}"
        self.d[19] = [left, self.peerless_set, right]
        # Three independently compiled instantiations have identical machine
        # code and field layouts for the two generic formatting functions.
        for i in (14, 15, 16, 17, 19):
            items = self.fresh[len(self.raw[i])]
            assert len(items) == 3
            for item in items:
                assert bytes.fromhex(item["text"]) == self.raw[i]
                assert layout(item["fields"]) == layout(self.fields[i])
        peers = self.twins(14)
        assert len(peers) == 3
        patterns = [self.refs(t, self.fields[14]) for t in peers]
        fixed = {j: agree(p[j] for p in patterns) for j in [1, 3, 4, 6, 8, 10, 12]}
        assert fixed[1] == fixed[10] and self.ro(fixed[1], 2) == b", "
        assert self.ro(fixed[3], 1) == b"\n" and self.ro(fixed[6], 2) == b",\n"
        assert fixed[6] == fixed[8] and fixed[4] == fixed[12]
        assert self.relro(fixed[4]+8, 16) == struct.pack("<QQ", 24, 8)
        # Match element formatters independently of iterator selection.
        book_fmts = {t for obj in self.fresh[296] for t in self.object_matches(obj)
                     if self.ro(e(t, 0x23, "lea"), 12) == b"BookOrderKey"}
        assert len(book_fmts) == 2
        vals = [t for t in self.fdes[71] if self.text(t).startswith(
                bytes.fromhex("4883ec28488b078b4810894c24200f10000f29442410"))
                and self.ro(e(t, 0x32, "lea"), 15) == b"\nValidator(\xc0\x01)\0"]
        assert len(vals) == 2
        self.log["validator_formatters"] = vals
        names = [b"CertifiedTwoChain", b"CommitTx", b"CommitBlock", b"VoteTx", b"VoteBlock", b"Propose"]
        def stages(t):
            if not self.text(t).startswith(bytes.fromhex("488b070fb600c1e003488d0d")):
                return False
            lens = self.decode(t)[9][1]
            if self.ro(lens, 48) != struct.pack("<6Q", *map(len, names)):
                return False
            ptrs = e(t, 0x14, "lea")
            return all(self.ro(self.got[ptrs+8*j], len(n)) == n for j, n in enumerate(names))

        stage = one(t for t in self.fdes[47] if stages(t))
        # Navigation locations isolate each code neighborhood. 534 is a
        # complete match. 470/471 only support instruction shape and layout;
        # preserve all differences outside relocations as negative evidence.
        candidates = {}
        for size in [470, 471, 534]:
            item = one(self.fresh[size])
            code = bytes.fromhex(item["text"])
            fields = item["fields"]
            group = [t for t in self.fdes[size] if self.text(t)[:256] == code[:256]
                     and all(f["offset"] in {o for _, _, o in self.decode(t).values()}
                             for f in fields)]
            if size == 534:
                group = self.object_matches(item)
            candidates[size] = {t: self.refs(t, fields) for t in group}
        self.log["iter_candidates"] = {str(n): list(group) for n, group in candidates.items()}
        for idx, size in [(14, 534), (15, 471), (16, 470), (17, 471)]:
            adj = near(a[idx], peers)
            exemplar = self.refs(adj, self.fields[idx])[0]
            locs = [v for _, v, _ in self.decode(exemplar).values()
                    if not exemplar <= v < exemplar+self.size(exemplar)]
            it = one(t for t, targets in candidates[size].items() if targets == locs)
            if idx == 16:
                assert agree(e(0x25ebdb0, k) for k in (0x24e, 0x299, 0x2f3)) == it
                fmt = stage
            elif idx == 14:
                fmt = near(a[idx], vals)
            else:
                fmt = near(a[idx], book_fmts)
            self.d[idx] = [it if j in (0, 7, 9) else fmt if j in (2, 5, 11, 13)
                           else fixed[j] for j in range(14)]
            fields = one(self.fresh[size])["fields"]
            rust = unlinked(bytes.fromhex(one(self.fresh[size])["text"]), fields)
            target = unlinked(self.text(it), fields)
            self.log[f"iter_differences_{idx}"] = [j for j in range(size) if rust[j] != target[j]]
        self.controls["other_book_order_unit"] = (17, self.d[15])

    def predict(self):
        self.common()
        self.archive()
        self.locate_data()
        self.concat()
        self.properties()
        self.system()
        self.maps()
        self.debug()
        self.log["external_edges"] = self.edges
        assert set(self.d) == set(range(30))
        result, fields = [], []
        for i, row in enumerate(self.w):
            placed = place(row, self.raw[i], self.d[i])
            decoded = {off: (op, dst) for op, dst, off
                       in instructions(placed, row["start"]).values()}
            outputs = []
            for f, value in zip(row["fields"], self.d[i], strict=True):
                op, addr = decoded[f["offset"]]
                assert addr == value, (i, f)
                if f["kind"] == 9:
                    assert self.in_section(addr, ".got")
                elif f["kind"] == 4:
                    assert addr == self.unwind or addr in self.image.frames
                outputs.append(dict(offset=f["offset"], opcode=op, address=value,
                                    symbol_base=value-f["addend"]-4, resolved=self.got.get(addr)))
            fields.append(outputs)
            result.append(placed)
        alts = {name: (idx, place(self.w[idx], self.raw[idx], values))
                for name, (idx, values) in self.controls.items()}
        self.decode.cache_clear()
        return result, fields, self.log, alts


def blinded(image, original, inputs, fill):
    text = image.sections[".text"]
    bias = text["address"] - text["offset"]
    censored = bytearray(original)
    for w in inputs:
        start, end = w["start"], w["end"]
        assert image.frames[start]["end"] == end
        censored[start-bias:end-bias] = bytes([fill]) * (end-start)
    image.data = bytes(censored)
    for w in inputs:
        n = w["end"] - w["start"]
        assert image.read(".text", w["start"], n) == bytes([fill]) * n


def audit_sources(root, image, log, inputs, compare):
    # Do not deserialize historical comparison records (including their
    # destinations) until the complete predictions and controls are fixed.
    for row in inputs:
        spec = row["relocations"]
        result = read_json(root / spec["path"])
        for key in spec["pointer"]:
            result = result[key]
        assert layout(result) == layout(row["fields"])
    verified = {}
    for item in read_json(HERE / "anchors.json"):
        a, size = item["start"], item["end"] - item["start"]
        assert image.frames[a]["end"] == item["end"]
        assert not any(w["start"] <= a < w["end"] for w in inputs)
        compiled = source(root, item["source"], size)
        actual = image.read(".text", a, size)
        match = compare(compiled, actual, item["fields"])
        assert match["relocation_qualified"]
        verified[hex(a)] = dict(label=item["label"], target_body_sha256=sha(actual), comparison=match)
    for k, a in log["runtime"].items():
        assert k in verified[hex(a)]["label"], (k, a)
    return verified


def unwind_report(unwind, original, inputs, log):
    image = unwind.Image(original, unwind.TARGET_NAMES)
    probes = read_json(HERE / "fresh_frames.json")
    fresh = read_json(HERE / "fresh.json")
    assert [t["section"] for t in probes] == [r["section"] for r in fresh]

    def materialize(frame):
        def encode(t):
            if isinstance(t, bytes):
                return t.hex()
            if isinstance(t, tuple):
                return list(t)
            return t
        return {key: encode(frame[key]) for key in unwind.FIELDS}

    report = []
    for i, w in enumerate(inputs):
        frame = image.frame(w["start"])
        record = materialize(frame)
        assert frame["range"] == w["end"]-w["start"]
        checks = []
        sources = []
        if i in (10, 14, 15, 16, 17, 19):
            for t in probes:
                if t["frame"]["range"] == frame["range"]:
                    sources.append((t["symbol"], t["frame"]))
            assert len(sources) == (1 if i == 10 else 3)
        else:
            # Identical-template neighbors are secondary consistency checks
            # only, never compiler-unwind matches.
            for a in log.get(f"qualified_peers_{i}", []):
                sources.append((hex(a), materialize(image.frame(a))))
        for name, comparison in sources:
            diff = [k for k in unwind.FIELDS if record[k] != comparison[k]]
            status = "equal" if not diff else "different"
            if diff == ["cfa"] and unwind.trimmed(frame["cfa"]) == unwind.trimmed(
                    bytes.fromhex(comparison["cfa"])):
                status = "padding"
            checks.append(dict(origin=name, differences=diff, status=status))
        kind = ("none" if not checks else
                "rustc" if i in (10, 14, 15, 16, 17, 19) else "disjoint_peer")
        report.append(dict(start=w["start"], fde=frame["fde"], cie=frame["cie_va"],
                           lsda=frame["lsda_va"], record=record, kind=kind, checks=checks))
    return report


def verify(root, write):
    sys.path.insert(0, str(root / "research/work-items/RE-009-i3910-a-snapshot-vectors"))
    import verify as elf
    import unwind_compare_115 as unwind
    from byte_progress import compare
    image = elf.Image(root / "artifacts/node/115/hl-node", target=True)
    original = image.data
    assert sha(original) == SHA
    inputs = read_json(HERE / "inputs.json")
    raw = templates(root, inputs)
    predictions = []
    for fill in (0x55, 0xaa):
        blinded(image, original, inputs, fill)
        answer = Resolver(root, image, inputs, raw).predict()
        predictions.append(answer)
        print(f"fill {fill:#x} -> {sha(b''.join(answer[0]))}")
    assert predictions[0] == predictions[1]
    placed, bindings, inference, alternatives = predictions[0]
    binary = b"".join(placed)
    # All bodies, addresses and variants are frozen before this point.
    image.data = original
    anchors = audit_sources(root, image, inference, inputs, compare)
    prior = read_json(HERE / "baseline.json")
    records, actuals = [], []
    offset = 0
    flips = 0
    for i, (w, prev, body) in enumerate(zip(inputs, prior, placed, strict=True)):
        assert prev["id"] == w["id"]
        fields = w["fields"]
        masks = prev["residual"]
        assert set(layout(masks)) <= set(layout(fields))
        actual = image.read(".text", w["start"], len(body))
        actuals.append(actual)
        earlier = source(root, prev["source"], len(body))
        first, baseline, match = (compare(raw[i], actual, fields), compare(earlier, actual, masks),
                                  compare(body, actual, []))
        assert first["relocation_qualified"] and baseline["relocation_qualified"]
        assert match["raw_equal"] and match["relocation_bytes"] == 0
        for f in fields:
            changed = bytearray(body)
            changed[f["offset"]] ^= 1
            result = compare(bytes(changed), actual, [])
            assert not result["raw_equal"] and not result["relocation_qualified"]
            flips += 1
        damaged = bytes([body[0] ^ 1]) + body[1:]
        assert not compare(damaged, actual, fields)["relocation_qualified"]
        records.append(dict(id=w["id"], start=w["start"], end=w["end"], source_offset=offset,
                            source_size=len(body), source_body_sha256=sha(body),
                            target_body_sha256=sha(actual), source_comparison=first,
                            previous_comparison=baseline, addresses=bindings[i],
                            comparison=match, relocations=[]))
        offset += len(body)
    controls = {}
    for name, (idx, candidate) in alternatives.items():
        failed = compare(candidate, actuals[idx], [])
        assert not failed["relocation_qualified"]
        controls[name] = dict(start=inputs[idx]["start"], source_body_sha256=sha(candidate),
                              comparison=failed)
    del image
    frames = unwind_report(unwind, original, inputs, inference)
    total = dict(windows=len(records), bytes=len(binary), original_fields=flips,
                 original_equal=sum(row["source_comparison"]["raw_equal_bytes"] for row in records),
                 prior_equal=sum(row["previous_comparison"]["raw_equal_bytes"] for row in records),
                 prior_fields=sum(len(w["residual"]) for w in prior),
                 placed_equal=sum(row["comparison"]["raw_equal_bytes"] for row in records),
                 retained_masks=0, rejected_field_mutations=flips, rejected_opcode_mutations=len(records),
                 rejected_alternatives=len(controls))
    assert total["prior_fields"] == 165 and flips == 221 and len(binary) == 8346
    result = dict(target="node115", sha256=SHA, fills=[85, 170], placed_sha256=sha(binary),
                  totals=total, inference=inference, anchors=anchors, controls=controls,
                  records=records, unwind=frames)
    for name, data in [("placed.bin", binary),
                       ("comparison.json", (json.dumps(result, indent=2) + "\n").encode())]:
        if write:
            (HERE / name).write_bytes(data)
        else:
            assert (HERE / name).read_bytes() == data, name
    print(json.dumps(total))
    print("fresh rustc unwind status", [(hex(f["start"]), sorted({c["status"] for c in f["checks"]}))
                                      for f in frames if f["kind"] == "rustc"])
    print("verified", sha(binary))


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("re-run without Python optimization")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=HERE.parents[2])
    parser.add_argument("--write", action="store_true", help="regenerate placed.bin and comparison.json")
    args = parser.parse_args()
    verify(args.root.resolve(), args.write)
