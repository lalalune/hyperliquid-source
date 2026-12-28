# SPDX-License-Identifier: MIT
"""Resolve actual probe references. Do not search same-name instantiations."""
from collections import defaultdict
from dataclasses import dataclass
import re
import struct

import unwind_compare_115 as uw


def need(ok, why):
    if not ok:
        raise ValueError(why)


def relative(elf, at):
    return at + 4 + int.from_bytes(elf.read(at, 4), "little", signed=True)


def slots(elf):
    return {o: a for o, i, a in elf.rela(".rela.dyn") if i & 0xffffffff == 8}


def positions(size, fields):
    skip = set()
    for pos, kind in fields:
        need(kind in (2, 4, 9, 22, 23, 41, 42), f"unsupported relocation {kind}")
        need(0 <= pos <= size - 4, "field crosses a function boundary")
        for i in range(pos, pos + 4):
            need(i not in skip, "overlapping fields")
            skip.add(i)
    return [i for i in range(size) if i not in skip]


@dataclass(frozen=True)
class Body:
    length: int
    extent: int
    raw: int
    fixed: int
    equal: int
    unwind: str

    @property
    def matched(self):
        return self.length == self.extent and self.fixed == self.equal

    def row(self):
        counts = [self.raw, self.equal, self.fixed] if self.length == self.extent else ["-"] * 3
        return [self.length, *counts, self.unwind]


class Probe:
    def __init__(self, v, elf, target, native):
        self.v, self.elf = v, elf
        self.target, self.native = target, native
        self.image = uw.Image(elf.b)
        self.slots, self.actual = slots(elf), slots(native)
        self.syms = elf.symbols()
        self.functions = defaultdict(list)
        self.text = elf.rows.index(elf.sec[".text"])
        for name, kind, section, addr, size in self.syms:
            if kind == 2 and section == self.text and size:
                self.functions[addr].append((name, size))
        self.refs = {}
        for at, info, add in elf.rela(".rela.text"):
            need(at not in self.refs, "duplicate reference")
            self.refs[at] = (info & 0xffffffff, self.syms[info >> 32], add)
        self.nodes = {}
        self.at = {}
        self.sites = defaultdict(list)
        self.outside = defaultdict(list)

    def fields(self, addr, size):
        return sorted((at - addr, kind) for at, (kind, _, _) in self.refs.items()
                      if addr <= at < addr + size)

    def local(self, at):
        kind, (_, ty, section, base, _), add = self.refs[at]
        need(kind in (2, 4, *self.v.GOT), "not a relative address")
        site = relative(self.elf, at)
        need(kind not in self.v.GOT or site in self.slots, "unbound dynamic slot")
        addr = self.slots[site] if kind in self.v.GOT else site
        need(ty in (2, 3) and section == self.text, "not a text reference")
        need(addr == base + add + 4, "linked address and relocation disagree")
        need(addr in self.functions, "no compiled function at destination")
        return addr

    def measure(self, addr, va):
        size, = {size for _, size in self.functions[addr]}
        wanted = self.target.frame(va)
        source = self.image.frame(addr)
        need(size == source["range"], "compiler symbol and unwind extent disagree")
        extent = wanted["range"]
        why = uw.cause(source, wanted)
        if size != extent:
            return Body(size, extent, 0, 0, 0, why)
        have, want = self.elf.read(addr, size), self.native.read(va, extent)
        fixed = positions(size, self.fields(addr, size))
        raw = sum(a == b for a, b in zip(have, want, strict=True))
        return Body(size, extent, raw, len(fixed), sum(have[i] == want[i] for i in fixed), why)

    def observe(self, at, va, site):
        addr = self.local(at)
        need(self.nodes.setdefault(va, addr) == addr, f"two destinations for {va:x}")
        self.sites[va].append(site)
        self.at[site] = at

    def direct(self, original):
        v = self.v
        doc, expected = v.committed()
        built = v.extract(self.elf, v.UNITS[0])
        blob, records = v.analyse(built, self.native)
        if original:
            need(built == expected and records == doc["records"], "original probe drift")
        need(blob == (v.PACKET / "bodies.bin").read_bytes(), "original parent bytes changed")
        for spec, r, old in zip(v.SPEC, records, doc["records"], strict=True):
            key, pat, size = spec[:3]
            need(r["relocations"] == old["relocations"], "parent fields changed")
            need(r["start"] == old["start"], "parent address changed")
            hits = {a for n, k, section, a, z in self.syms
                    if k == 2 and section == self.text and re.search(pat, n) and z == size}
            start, = hits
            need(uw.cause(self.image.frame(start), self.target.frame(r["start"])) == "equal",
                 "parent unwind mismatch")
            for s, before in zip(r["sites"], old["sites"], strict=True):
                off, dest = s["offset"], s["destination"]
                need((off, dest) == (before["offset"], before["destination"]), "parent operand changed")
                if not re.fullmatch("[0-9a-f]+", dest) or int(dest, 16) not in self.target.fdes:
                    continue
                va = int(dest, 16)
                label = f"{key}+{off}"
                _, ref, _ = self.refs[start + off]
                if not ref[2]:
                    need((ref[0], va) in (("_rjem_malloc", 0x6355830), ("_rjem_sdallocx", 0x635de30)),
                         "unexpected external function")
                    self.outside[va].append(label)
                    continue
                self.observe(start + off, va, label)
        return {va: self.measure(addr, va) for va, addr in self.nodes.items()}

    def children(self, va):
        """Follow only on an equal body, using its own fields and both link maps."""
        addr = self.nodes[va]
        body = self.measure(addr, va)
        need(body.matched, f"different parent {va:x}")
        for off, kind in self.fields(addr, body.length):
            if kind not in (2, 4, *self.v.GOT):
                continue
            at = va + off
            site = relative(self.native, at)
            dest = self.actual.get(site) if kind in self.v.GOT else site
            if dest not in self.target.fdes:
                continue
            _, ref, _ = self.refs[addr + off]
            if not ref[2]:
                need(ref[0].startswith("_rjem_"), "unexpected external")
                continue
            self.observe(addr + off, dest, f"{va:x}+{off}")
            yield dest


# Relocation offsets within Display for ClientBlocksError and its nested
# printer. The four unformatted strings have explicit lengths. The other
# four ranges include the zero terminating each Rust format stream.
TEXT = {
    0x5aaa0c0: {37: 17, 66: 25, 95: 32, 124: 12, 204: 34, 289: 39, 374: 38},
    0x53d57b0: {34: 2},
}


def same_text(a, b):
    need(a == b, "different literal or format stream")


def table(elf, addr):
    base = relative(elf, addr + 10)
    return [base + n - addr for n in struct.unpack("<7i", elf.read(base, 28))]


def same_table(have, want):
    need(have == want and len(set(have)) == 7, "different switch")


def changed(blob):
    for pos in range(len(blob)):
        yield blob[:pos] + bytes([blob[pos] ^ 1]) + blob[pos + 1:]


def refused(check, *args):
    try:
        check(*args)
    except ValueError:
        return
    raise ValueError(f"{check.__name__} accepted a negative control")


def formatter(probe):
    va = 0x5aaa0c0
    cases = table(probe.elf, probe.nodes[va])
    target_cases = table(probe.native, va)
    same_table(cases, target_cases)
    for i in range(len(cases)):
        other = cases[:]
        j = (i + 1) % len(cases)
        other[i], other[j] = other[j], other[i]
        refused(same_table, other, target_cases)
    count = 0
    for fun, fields in TEXT.items():
        loc = probe.nodes[fun]
        for off, size in fields.items():
            need(probe.refs[loc + off][0] == 2, "expected PC32 data reference")
            a = probe.elf.read(relative(probe.elf, loc + off), size)
            b = probe.native.read(relative(probe.native, fun + off), size)
            same_text(a, b)
            if off in (204, 289, 374, 34):
                need(a[-1] == 0 and 0 not in a[:-1], "format stream length")
            for wrong in changed(a):
                refused(same_text, wrong, b)
                count += 1
    print(f"seven switch permutations and {count} corrupted text bytes rejected")
