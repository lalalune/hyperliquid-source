#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""RE-004 #3908: the node #115 routes into float_to_decimal_common_exact<f64>
(0x167bc20) and the precisions they pass.

Static part: every code reference to the exact formatter, to its Grisu and
Dragon slots and to the eight functions with a transfer to it, and every fmt
template that code or a RELATIVE relocation points at, parsed as a 1.95
template. Dynamic part: the two helpers whose templates carry a precision,
0x1506710 ({:.1$} with Count 8) and 0x44a61d0 ({:.10}), interpreted from their
entries with the ties packet's interpreter, plus byte controls.

Usage: python3 verify.py [--write]     (needs the LFS target; never runs it)
"""
import argparse
import collections
import importlib.util
import pathlib
import re
import struct
import sys
import time

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as X  # noqa: E402

# Interpreter (movss/psrld/pslld register forms), oracle and Dragon controls.
_SPEC = importlib.util.spec_from_file_location(
    "exact_float_ties", HERE.parent / "RE-004-node115-exact-float-ties" / "verify.py")
T = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(T)

ROUTES = HERE / "routes.tsv"
VECTORS = HERE / "vectors.tsv"

EXACT = 0x167BC20
GRISU, DRAGON = 0x1682EE0, 0x1683960
GRISU_SLOT, DRAGON_SLOT = 0x64E1E70, 0x64E1E80
SLOT_SITES = {GRISU_SLOT: {0x167BE7A}, DRAGON_SLOT: {0x167BF2E}}
DISPLAY_SLOT = 0x64E0A78
# FDE starts of the functions with a transfer to EXACT; names are inferred (README).
ENTRIES = {
    0x1688740: "<f64 as Display>::fmt",
    0x1688450: "<f64 as Debug>::fmt",
    0x24A7AD0: "<&f64 as Debug>::fmt",
    0x46DC810: "<&f64 as Debug>::fmt",
    0x46DD7B0: "<&f64 as Display>::fmt",
    0x15EA310: "Debug of Duration(f64)",
    0x46DD3A0: "Debug of Duration(f64)",
    0x5615F60: "Debug of Duration(f64)",
}
TRANSFERS = {0x15EA4AD, 0x15EA4C5, 0x16884B7, 0x168876F, 0x24A7B3A, 0x46DC87A,
             0x46DD53D, 0x46DD555, 0x46DD7E2, 0x56160FD, 0x5616115}
DEBUG_LIMITS = {0x459298: 1e16, 0x459B50: 1e-4}   # operands of 0x1688450
DURATION_NAME = (0x458EA8, b"Duration")
# Templates with a precision: lea site, FDE, the load of the Display slot, text.
PRECISION = {
    0x458CA8: (0x1506746, 0x1506710, 0x150672A, "{0:.1$}"),
    0x459898: (0x44A61F6, 0x44A61D0, 0x44A61EA, "{0:.10}"),
    0x61C5B8: (0x2E66AC8, 0x2E65FC0, 0x2E66AB9, "current bandwidth = {0:.1}B/s"),
    0x620FD5: (0x2E83B78, 0x2E83070, 0x2E83B69, "current bandwidth = {0:.1}B/s"),
}
PLAIN = {0x43B857: "{0:}", 0x436755: "Duration({0:})",
         0x4481B6: "spot={0:} dust_sum={1:} rel_diff={2:}"}
COUNT_STORES = (0x1506736, bytes.fromhex("48c744243800000000"),   # Argument 1: value = null
                0x150673F, bytes.fromhex("66c74424400800"))        # Count 8
COUNT_IMM = 0x1506744
DEFAULT_FLAGS = 0x60000020      # fill ' ', alignment unknown
WIDTH_FLAG, PRECISION_FLAG = 1 << 27, 1 << 28

WIRE, QTY = 0x1506710, 0x44A61D0
ALLOCATOR = {0x64DF480: "malloc", 0x64DF588: "realloc", 0x64DF4A0: "sdallocx",
             0x64DF590: "mallocx", 0x64DF580: "rallocx", 0x64DF498: "alloc_error"}
SERVED = ("malloc", "realloc", "sdallocx")
OUT = X.HEAP_BASE + 0x400
ARENA = X.HEAP_BASE + 0x1000

need = T.need


# --- static census ------------------------------------------------------------------

def scan_text(img, interest):
    """References in .text to `interest` (rel32 call/jmp/jcc and RIP-relative operands),
    each confirmed by the shared decoder at its start, plus every lea target in .rodata."""
    base, text = img.text_bytes()
    ro = img.named[".rodata"]
    lo, hi = ro["address"], ro["address"] + ro["size"]
    hits = collections.defaultdict(list)
    leas = collections.defaultdict(list)
    size = len(text)

    def read(a, k):
        return text[a - base:a - base + k]

    def confirm(va, nxt, t):
        try:
            row = X.decode(read, va)
        except (X.EvidenceError, IndexError):
            return False
        if row.next != nxt:
            return False
        if row.target == t or any(o and o[0] == "m" and o[1] is None and o[2] is None and o[4] == t
                                  for o in (row.a, row.b)):
            hits[t].append((va, row.op))
            return True
        return False

    for m in re.finditer(rb"[\xe8\xe9]", text):
        q = m.start()
        if q + 5 <= size:
            t = base + q + 5 + struct.unpack_from("<i", text, q + 1)[0]
            if t in interest:
                confirm(base + q, base + q + 5, t)
    for m in re.finditer(rb"\x0f[\x80-\x8f]", text):
        q = m.start()
        if q + 6 <= size:
            t = base + q + 6 + struct.unpack_from("<i", text, q + 2)[0]
            if t in interest:
                confirm(base + q, base + q + 6, t)
    for m in re.finditer(rb"[\x8b\x8d][\x05\x0d\x15\x1d\x25\x2d\x35\x3d]|\xff[\x15\x25]", text):
        q = m.start()
        if q + 6 > size:
            continue
        t = base + q + 6 + struct.unpack_from("<i", text, q + 2)[0]
        va = base + q - 1 if q and 0x40 <= text[q - 1] <= 0x4F else base + q
        if t in interest:
            confirm(va, base + q + 6, t)
        elif text[q] == 0x8D and lo <= t < hi:
            leas[t].append(va)
    return hits, leas


def valid_fill(flags):
    fill = flags & 0x1FFFFF
    return fill <= 0x10FFFF and not 0xD800 <= fill <= 0xDFFF


def parse_template(img, va):
    """Strict 1.95 fmt::Arguments template at va: parts, or None."""
    blob = img.blob
    try:
        start = img.offset(va)
    except X.EvidenceError:
        return None
    ro = img.named[".rodata"]
    end = ro["offset"] + ro["size"]
    i, parts, following = start, [], 0
    while True:
        if i >= end or i - start > 0x10000:
            return None
        n = blob[i]
        i += 1
        if n == 0:
            break
        if n < 0x80 or n == 0x80:
            if n == 0x80:
                if i + 2 > end:
                    return None
                n = struct.unpack_from("<H", blob, i)[0]
                i += 2
            if i + n > end:
                return None
            try:
                parts.append(bytes(blob[i:i + n]).decode("utf-8"))
            except UnicodeDecodeError:
                return None
            i += n
            continue
        if n < 0xC0:
            return None
        fields = {}
        for bit, name, width in ((1, "flags", 4), (2, "width", 2), (4, "precision", 2), (8, "index", 2)):
            if n & bit:
                if i + width > end:
                    return None
                fields[name] = int.from_bytes(blob[i:i + width], "little")
                i += width
        flags = fields.get("flags")
        if flags is not None and not valid_fill(flags):
            return None
        if "precision" in fields and (flags is None or not flags & PRECISION_FLAG):
            return None
        if n & 0x10 and "width" not in fields or n & 0x20 and "precision" not in fields:
            return None
        index = fields.get("index", following)
        following = index + 1
        for key in ("index",) + (("width",) if n & 0x10 else ()) + (("precision",) if n & 0x20 else ()):
            if fields.get(key, 0) > 0xFF:
                return None
        parts.append((n, flags, fields.get("width"), fields.get("precision"), index))
    if not any(isinstance(p, tuple) for p in parts):
        return None
    return parts


def render(parts):
    out = []
    for p in parts:
        if isinstance(p, str):
            out.append(p.replace("\n", "\\n").replace("\t", "\\t"))
            continue
        n, flags, width, precision, index = p
        spec = ""
        if width is not None:
            spec += "%d%s" % (width, "$" if n & 0x10 else "")
        if precision is not None:
            spec += ".%d%s" % (precision, "$" if n & 0x20 else "")
        if flags is not None and flags & ~(WIDTH_FLAG | PRECISION_FLAG) != DEFAULT_FLAGS:
            spec += "<flags %#x>" % flags
        out.append("{%d:%s}" % (index, spec))
    return "".join(out)


def decode_chain(img, start, stop):
    """Linear decode from start; must land exactly on stop."""
    rows, va = [], start
    read = lambda a, k: img.blob[img.offset(a):img.offset(a) + k]  # noqa: E731
    while va < stop:
        try:
            row = X.decode(read, va)
        except (X.EvidenceError, IndexError, KeyError):
            return None
        row.data = bytes(read(va, row.size))
        rows.append(row)
        va = row.next
    return rows if va == stop else None


def static_census(img, log):
    rel = img.relative()
    out = []
    need(rel.get(GRISU_SLOT) == GRISU and rel.get(DRAGON_SLOT) == DRAGON, "Grisu/Dragon exact slots")
    holders = {t: sorted(s for s, v in rel.items() if v == t) for t in (GRISU, DRAGON, EXACT)}
    need(holders == {GRISU: [GRISU_SLOT], DRAGON: [DRAGON_SLOT], EXACT: []}, "RELATIVE holders %s" % holders)
    entry_slots = {s: t for s, t in rel.items() if t in ENTRIES}
    vtables = {s - 0x18: t for s, t in entry_slots.items()
               if struct.unpack_from("<3Q", img.blob, img.offset(s - 0x18)) == (0, 8, 8)}
    interest = {EXACT, GRISU, DRAGON, GRISU_SLOT, DRAGON_SLOT} | set(ENTRIES) | set(entry_slots) | set(vtables)
    t0 = time.time()
    hits, leas = scan_text(img, interest)
    print("scan %.1f s" % (time.time() - t0), file=sys.stderr)

    # 1. Exact digit generation is reached only through 0x167bc20.
    for slot, sites in SLOT_SITES.items():
        got = {va for va, _ in hits[slot]}
        need(got == sites, "references to slot %#x: %s" % (slot, sorted(map(hex, got))))
        for va in sorted(got):
            out.append(("exact-slot", va, img.fde(va)[0], "call [%#x] -> %#x" % (slot, rel[slot])))
    need(not hits[GRISU] and not hits[DRAGON], "direct references to Grisu/Dragon exact")
    log("Grisu exact %#x and Dragon exact %#x: one slot each, called only at %#x and %#x (both in %#x)"
        % (GRISU, DRAGON, min(SLOT_SITES[GRISU_SLOT]), min(SLOT_SITES[DRAGON_SLOT]), EXACT))

    # 2. Transfers into 0x167bc20 and the eight functions that hold them.
    got = {va: op for va, op in hits[EXACT]}
    need(set(got) == TRANSFERS, "transfers to %#x: %s" % (EXACT, sorted(map(hex, got))))
    need(all(op in ("call", "jmp") for op in got.values()), "transfer kinds %s" % set(got.values()))
    owners = collections.defaultdict(list)
    for va in sorted(got):
        owners[img.fde(va)[0]].append(va)
    need(set(owners) == set(ENTRIES), "owners %s" % sorted(map(hex, owners)))
    for fde, sites in sorted(owners.items()):
        start, end = img.fde(fde)
        body = bytes(img.blob[img.offset(start):img.offset(end)])
        tests = len(re.findall(rb"\xf7(?:[\xc0-\xc7]|[\x40-\x47][\x00-\xff])\x00\x00\x00\x10"
                               rb"|\xa9\x00\x00\x00\x10", body))
        need(tests >= len(sites), "%#x: %d tests of flag 0x10000000 for %d transfers" % (fde, tests, len(sites)))
        for va in sites:
            loads = []
            for back in range(4, 21):
                chain = decode_chain(img, va - back, va)
                if not chain or any(r.a == ("r", X.RDX) for r in chain[1:]):
                    continue
                r = chain[0]
                if r.op == "movzx" and r.a == ("r", X.RDX) and r.cc == 2 and r.b[0] == "m" \
                        and r.b[1] is not None and r.b[4] == 0x16:
                    loads.append((va - back, "u16 at Formatter+0x16"))
                elif r.op == "shr" and r.a == ("r", X.RDX) and r.b == ("i", 0x30) and r.width == 8:
                    loads.append((va - back, "options qword (Formatter+0x10) >> 48"))
            need(len(loads) == 1, "%#x: precision loads into edx before %#x: %s" % (fde, va, loads))
            out.append(("transfer", va, fde, "%s %#x; %s; edx = %s at %#x"
                        % (got[va], EXACT, ENTRIES[fde], loads[0][1], loads[0][0])))
    forms = collections.Counter(detail.split("edx = ")[1].split(" at 0x")[0] for kind, _, _, detail in out
                                if kind == "transfer")
    log("%#x is entered by %d transfers in %d functions; edx holds the Formatter precision before each (%s); "
        "each function tests flag 0x10000000 (precision set)"
        % (EXACT, len(got), len(owners), ", ".join("%s: %d" % kv for kv in sorted(forms.items()))))
    for addr, value in DEBUG_LIMITS.items():
        need(struct.unpack_from("<d", img.blob, img.offset(addr))[0] == value, "constant at %#x" % addr)
    name_at, name = DURATION_NAME
    need(bytes(img.blob[img.offset(name_at):img.offset(name_at) + len(name)]) == name, "Duration name")
    log("Debug identification: 0x1688450 compares |v| with 1e16 (%#x) and 1e-4 (%#x); the three "
        "575-byte functions first write %r (%#x)" % (min(DEBUG_LIMITS), max(DEBUG_LIMITS), name.decode(), name_at))

    # 3. Who references the eight functions.
    for fn in sorted(ENTRIES):
        for va, op in sorted(hits[fn]):
            out.append(("entry-ref", va, img.fde(va)[0], "%s %#x (%s)" % (op, fn, ENTRIES[fn])))
    loads = collections.Counter()
    for slot, fn in sorted(entry_slots.items()):
        reads = sorted(hits[slot])
        if reads:
            need(all(op == "mov" for _, op in reads), "slot %#x read other than by mov" % slot)
            for va, _ in reads:
                out.append(("argument-load", va, img.fde(va)[0], "mov [%#x] -> %#x (%s)" % (slot, fn, ENTRIES[fn])))
            loads[slot] = len(reads)
            continue
        table = slot - 0x18
        need(table in vtables, "slot %#x of %#x: no code read and no size-8 vtable" % (slot, fn))
        users = sorted(va for va, _ in hits[table])
        out.append(("vtable", table, "-", "fmt %#x (%s); %d code references: %s"
                    % (fn, ENTRIES[fn], len(users), " ".join(map(hex, users)) or "-")))
    need(loads[DISPLAY_SLOT] and set(loads) <= set(entry_slots), "Display slot loads")
    display = sorted(va for va, _ in hits[DISPLAY_SLOT])
    log("references: %d RELATIVE slots hold the eight entries; slots read by mov: %s; %d size-8 vtables; "
        "%d direct call/jmp/lea references to the entries"
        % (len(entry_slots), ", ".join("%#x x%d (%d functions)" % (s, n, len({img.fde(v)[0] for v, _ in hits[s]}))
                                       for s, n in sorted(loads.items())),
           len([s for s in entry_slots if s not in loads]), sum(len(hits[fn]) for fn in ENTRIES)))

    # 4. Templates: which of them carry a precision.
    ro = img.named[".rodata"]
    lo, hi = ro["address"], ro["address"] + ro["size"]
    relocated = collections.defaultdict(list)
    for slot, t in rel.items():
        if lo <= t < hi:
            relocated[t].append(slot)
    candidates = set(leas) | set(relocated)
    parsed = {t: p for t in candidates for p in [parse_template(img, t)] if p}
    for t, text in PLAIN.items():
        need(t in parsed and render(parsed[t]) == text, "plain template %#x: %s" % (t, parsed.get(t)))
    with_precision = {t: p for t, p in parsed.items() if any(isinstance(x, tuple) and x[3] is not None for x in p)}
    need(set(with_precision) == set(PRECISION), "templates with a precision: %s"
         % sorted((hex(t), render(p)) for t, p in with_precision.items()))
    log("templates: %d candidate addresses (%d lea targets, %d RELATIVE targets in .rodata) parse as %d "
        "templates; %d carry a precision" % (len(candidates), len(leas), len(relocated), len(parsed),
                                              len(with_precision)))
    for t, (site, fde, load, text) in sorted(PRECISION.items()):
        need(render(parsed[t]) == text, "template %#x renders %s" % (t, render(parsed[t])))
        need(leas[t] == [site] and not relocated[t], "references to template %#x: %s %s" % (t, leas[t], relocated[t]))
        need(img.fde(site)[0] == fde and load in {va for va, _ in hits[DISPLAY_SLOT]}, "site of %#x" % t)
        chain = decode_chain(img, load, site)
        need(chain is not None, "no linear decode from %#x to %#x" % (load, site))
        loaded = chain[0].a
        stores = [r for r in chain if r.op == "mov" and r.b == loaded and r.a[0] == "m"]
        need(len(stores) == 1, "stores of the Display pointer between %#x and %#x" % (load, site))
        detail = "%s; lea %#x; Display fn loaded at %#x, stored once" % (text, site, load)
        if t == 0x458CA8:
            for at, data in zip(COUNT_STORES[::2], COUNT_STORES[1::2]):
                need(any(r.va == at and r.data == data for r in chain), "Count store at %#x" % at)
            detail += "; Argument 1 = Count 8 (%#x, %#x)" % (COUNT_STORES[0], COUNT_STORES[2])
        out.append(("precision-template", t, fde, detail))
    log("precision templates: " + "; ".join("%#x %s in %#x" % (t, v[3], v[1]) for t, v in sorted(PRECISION.items())))
    return out


# --- helpers 0x1506710 and 0x44a61d0 --------------------------------------------------

class Heap:
    """Bump allocator: never reuses memory; a free must name a live block and its size."""

    def __init__(self):
        self.calls = collections.Counter()
        self.reset()

    def reset(self):
        self.next, self.live = ARENA, {}

    def take(self, size):
        need(0 < size <= 0x10000, "allocation of %#x bytes" % size)
        at = self.next
        self.next += -(-size // 16) * 16 + 16
        need(self.next <= X.HEAP_BASE + X.HEAP_SIZE, "arena exhausted")
        self.live[at] = size
        return at

    def malloc(self, m):
        self.calls["malloc"] += 1
        m.regs[X.RAX] = self.take(m.regs[X.RDI])

    def realloc(self, m):
        self.calls["realloc"] += 1
        old, size = m.regs[X.RDI], m.regs[X.RSI]
        need(old in self.live, "realloc of %#x" % old)
        at = self.take(size)
        m.memory.copy(at, old, min(size, self.live.pop(old)))
        m.regs[X.RAX] = at

    def sdallocx(self, m):
        self.calls["sdallocx"] += 1
        at, size, flags = m.regs[X.RDI], m.regs[X.RSI], m.regs[X.RDX] & 0xFFFFFFFF
        need(self.live.get(at) == size and flags == 0, "sdallocx(%#x, %#x, %#x)" % (at, size, flags))
        del self.live[at]


def helper_machine(img, patches=None):
    m = T.build(img, patches)
    heap = Heap()
    rel = img.relative()
    hooked = set()
    for slot, role in ALLOCATOR.items():
        target = rel[slot]
        m.slots[target] = m.calls[target] = getattr(heap, role) if role in SERVED else T.refuse(role)
        hooked.add(target)
    m.real = m.real - hooked
    return m, heap


def run_helper(m, heap, entry, bits):
    m.memory.reset()
    heap.reset()
    m.rounds, m.args, m.seen, m.out = 0, None, set(), []
    m.xmm = [X.POISON | X.POISON << 64] * 16
    m.xmm[0] = bits
    rax = m.run(entry, {X.RDI: OUT})
    need(rax == OUT, "helper returned %#x" % rax)
    cap, ptr, length = struct.unpack("<3Q", m.memory.bytes_at(OUT, 24))
    need(heap.live == {ptr: cap} and 0 < length <= cap, "live blocks %s" % heap.live)
    return m.memory.bytes_at(ptr, length).decode("ascii")


def wire_text(s):
    """0x1506710 after {:.1$}: drop final '0' bytes, then one final '.', then "-0" -> "0"."""
    s = s.rstrip("0")
    if s.endswith("."):
        s = s[:-1]
    return "0" if s == "-0" else s


def qty_text(s):
    """0x44a61d0 after {:.10}: drop final '0' bytes while the text does not end in ".0"."""
    while s.endswith("0") and not s.endswith(".0"):
        s = s[:-1]
    return "0.0" if s == "-0.0" else s


HELPERS = {"wire": (WIRE, 8, wire_text), "qty": (QTY, 10, qty_text)}


def vector_rows():
    rows = []
    for helper, (_, p, _) in HELPERS.items():
        half = 2.0 ** -(p + 1)

        def add(name, value):
            rows.append((helper, name, value if isinstance(value, int) else T.as_bits(value)))

        for k in (1, 3, 5, 7, 9, 11, 13, 15, 21, 23, 25, 27):
            add("tie %d*2^-%d" % (k, p + 1), k * half)
        for whole, k in ((1, 1), (1, 3), (12345, 5), (12345, 7), (2 ** 30, 9), (2 ** 30, 11)):
            add("tie %d+%d*2^-%d" % (whole, k, p + 1), whole + k * half)
        for k in (1, 3, 5, 7):
            add("tie -%d*2^-%d" % (k, p + 1), -k * half)
        for name, value in (("0.1", 0.1), ("0.3", 0.3), ("1.5", 1.5), ("100", 100.0), ("1e20", 1e20),
                            ("123.456789012", 123.456789012), ("0", 0.0), ("-0", -0.0),
                            ("-1e-9", -1e-9), ("-4e-9", -4e-9), ("-1e-11", -1e-11), ("-6e-11", -6e-11),
                            ("max", 1.7976931348623157e308)):
            add(name, value)
        for name, bits in (("2^-1074", 1), ("-2^-1074", (1 << 63) | 1), ("NaN", 0x7FF8000000000000),
                           ("inf", 0x7FF0000000000000), ("-inf", 0xFFF0000000000000)):
            add(name, bits)
    return rows


def expected(helper, bits, rule="even", p=None):
    _, precision, trim = HELPERS[helper]
    return trim(T.oracle(bits, precision if p is None else p, False, rule))


def emulate(img, rows, patches=None):
    m, heap = helper_machine(img, patches)
    T.X.decode = T.decode_with_register_forms
    out = []
    try:
        for helper, name, bits in rows:
            entry = HELPERS[helper][0]
            try:
                text = run_helper(m, heap, entry, bits)
                path = T.path_of(m)
            except (T.Fail, X.Halt, X.EvidenceError, X.Panicked) as e:
                out.append((helper, name, bits, None, ("stopped", str(e)), 0))
                continue
            out.append((helper, name, bits, text, path, m.rounds))
    finally:
        T.X.decode = T.SHARED_DECODE
    return out, dict(heap.calls), m.steps


def table(results):
    lines = ["helper\tname\tbits\tpath\tdecision\trounds\ttext"]
    for helper, name, bits, text, path, rounds in results:
        lines.append("%s\t%s\t%016x\t%s\t%s\t%d\t%s" % (helper, name, bits, path[0], path[1], rounds, text))
    return "\n".join(lines) + "\n"


def routes_table(rows):
    lines = ["kind\taddress\tfde\tdetail"]
    for kind, va, fde, detail in rows:
        lines.append("%s\t%#x\t%s\t%s" % (kind, va, fde if fde == "-" else "%#x" % fde, detail))
    return "\n".join(lines) + "\n"


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--write", action="store_true", help="regenerate routes.tsv and vectors.tsv")
    args = ap.parse_args()
    sys.set_int_max_str_digits(0)
    started = time.time()
    img = X.load_image()
    log = print
    log("target %s" % X.SHA256)

    census = static_census(img, lambda s: log("[static] " + s))
    routes = routes_table(census)

    rows = vector_rows()
    base, calls, steps = emulate(img, rows)
    stopped = [r for r in base if r[3] is None]
    need(not stopped, "stopped rows: %s" % stopped[:3])
    ties = collections.Counter()
    for helper, name, bits, text, path, rounds in base:
        p = HELPERS[helper][1]
        need(text == expected(helper, bits), "%s %s: %r, oracle %r" % (helper, name, text, expected(helper, bits)))
        if T.is_tie(bits, p):
            need(path[0] == "dragon" and path[1].startswith("equal"), "%s %s: tie on path %s" % (helper, name, path))
            even_rule = T.oracle(bits, p, False, "even")
            need((path[1] == "equal-odd") == (T.oracle(bits, p, False, "down") != even_rule),
                 "%s %s: parity branch disagrees with the oracle" % (helper, name))
            ties[(helper, path[1])] += 1
        else:
            need(not path[1].startswith("equal"), "%s %s: non-tie on the equal branch" % (helper, name))
    half_up = sum(1 for helper, _, bits, text, _, _ in base if text != expected(helper, bits, "up"))
    log("[helpers] %d rows (%s) equal the half-even oracle with each helper's trimming; ties by branch: %s; "
        "half-up would change %d rows; allocator calls %s; %d instructions"
        % (len(base), ", ".join("%s %d" % (h, sum(1 for r in base if r[0] == h)) for h in HELPERS),
           ", ".join("%s %s %d" % (h, b, n) for (h, b), n in sorted(ties.items())), half_up,
           dict(sorted(calls.items())), steps))

    # Controls: the same rows through byte-patched copies.
    for at, data in zip(COUNT_STORES[::2], COUNT_STORES[1::2]):
        need(bytes(img.blob[img.offset(at):img.offset(at) + len(data)]) == data, "bytes at %#x" % at)
    controls = (
        ("parity inverted", T.CONTROLS["parity inverted"], lambda h, b: expected(h, b, "odd")),
        ("equal as greater", T.CONTROLS["equal as greater"], lambda h, b: expected(h, b, "up")),
        ("Count 9", {COUNT_IMM: 0x09}, lambda h, b: expected(h, b, p=9) if h == "wire" else expected(h, b)),
    )
    for label, patch, rule in controls:
        got, _, _ = emulate(img, rows, patch)
        changed = 0
        for (helper, name, bits, text, _, _), ref in zip(got, base):
            need(text == rule(helper, bits), "control %s, %s %s: %r vs %r" % (label, helper, name, text, rule(helper, bits)))
            changed += text != ref[3]
        need(changed > 0, "control %s changes nothing" % label)
        log("[control] %s %s: every row equals its predicted rule; %d of %d rows change"
            % (label, " ".join("%#x:%02x" % kv for kv in sorted(patch.items())), changed, len(rows)))

    vectors = table(base)
    if args.write:
        ROUTES.write_text(routes)
        VECTORS.write_text(vectors)
        log("wrote %s and %s" % (ROUTES.name, VECTORS.name))
    else:
        need(ROUTES.read_text() == routes, "routes.tsv differs from the census")
        need(VECTORS.read_text() == vectors, "vectors.tsv differs from the interpretation")
        log("routes.tsv (%d rows) and vectors.tsv (%d rows) reproduced" % (len(census), len(base)))
    print("elapsed %.0f s" % (time.time() - started), file=sys.stderr)


if __name__ == "__main__":
    try:
        main()
    except T.Fail as e:
        print("FAIL: %s" % e)
        sys.exit(1)
