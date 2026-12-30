#!/usr/bin/env python3
"""Run the node #115 rmp-serde Hip3Schema reader 0x1af49d0 offline on crafted records.

The reader and every function it reaches run from the bytes of the pinned
binary in tools/x86_115.py; only the jemalloc entry points and the libc
memcpy/memmove/memset/bcmp imports are served by Python stubs. The binary is
never executed.

    python3 -B research/work-items/RE-007-i3920-hip3-schema-reader/verify.py --check
    python3 -B research/work-items/RE-007-i3920-hip3-schema-reader/verify.py --write
    python3 -B research/work-items/RE-007-i3920-hip3-schema-reader/verify.py --self-test
"""
from __future__ import annotations

import argparse
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as X  # noqa: E402

ORACLE = HERE / "oracle.tsv"
READER = (0x1AF49D0, 0x1AF7887)
# jemalloc entry points (direct calls and GOT slots 0x64df480/0x64df4a0/0x64df588/0x64df598).
MALLOC, FREE, REALLOC, CALLOC = 0x6355830, 0x635DE30, 0x635A7A0, 0x6355900
GOT = {0x64DF480: MALLOC, 0x64DF4A0: FREE, 0x64DF588: REALLOC, 0x64DF598: CALLOC}
LIBC = ("memcpy", "memmove", "memset", "bcmp", "memcmp")
OK_SIZE = 0xB0
TREE = 1 << 63

IMG = X.load_image()


def imports():
    out = {}
    dynsym, dynstr = IMG.named[".dynsym"]["offset"], IMG.named[".dynstr"]["offset"]
    for slot, kind, _addend, sym in IMG.relocations():
        if kind == 6:
            off, = struct.unpack_from("<I", IMG.blob, dynsym + sym * 24)
            end = IMG.blob.index(b"\0", dynstr + off)
            out[slot] = IMG.blob[dynstr + off:end].decode()
    return out


class Text:
    """Every direct call into .text runs from the binary, except the stubbed allocator."""

    def __init__(self, stops):
        sec = IMG.named[".text"]
        self.lo, self.hi, self.stops = sec["address"], sec["address"] + sec["size"], stops

    def __contains__(self, va):
        return self.lo <= va < self.hi and va not in self.stops


class Reader:
    def __init__(self, patches=None, image=None):
        self.img = image or IMG
        self.vm = X.Machine(self.img, patches)
        self.vm.step_limit = 2_000_000
        self.mem = self.vm.memory
        rel = self.img.relative()
        for slot, target in GOT.items():
            if rel.get(slot) != target:
                raise SystemExit("GOT slot %#x does not hold %#x" % (slot, target))
        self.mem.statics.update(rel)
        hooks = {MALLOC: self.alloc, FREE: self.free, REALLOC: self.grow, CALLOC: self.calloc}
        for slot, name in imports().items():
            base = name.split("@")[0]
            if base in LIBC:
                self.mem.statics[slot] = slot
                hooks[slot] = {"memcpy": self.move, "memmove": self.move, "memset": self.fill}.get(base, self.compare)
        self.vm.slots.update(hooks)
        self.vm.calls.update(hooks)
        self.vm.real = Text(frozenset(hooks))

    # -- stubs -------------------------------------------------------------
    def alloc(self, vm, size=None):
        size = vm.regs[X.RDI] if size is None else size
        self.cursor = (self.cursor + 15) & ~15
        if not 0 < size or self.cursor + size >= X.HEAP_BASE + X.HEAP_SIZE:
            raise X.Halt("allocation of %d" % size)
        vm.regs[X.RAX] = self.cursor
        self.live[self.cursor] = size
        self.cursor += size

    def calloc(self, vm):
        size = vm.regs[X.RDI] * vm.regs[X.RSI]
        self.alloc(vm, size)
        self.mem.put_bytes(vm.regs[X.RAX], bytes(size))

    def free(self, vm):
        ptr, size = vm.regs[X.RDI], vm.regs[X.RSI]
        if self.live.pop(ptr, None) != size:
            raise X.Halt("free of %#x size %d" % (ptr, size))

    def grow(self, vm):
        old, size = vm.regs[X.RDI], vm.regs[X.RSI]
        previous = self.live.pop(old)
        vm.regs[X.RDI] = size
        self.alloc(vm)
        self.mem.copy(vm.regs[X.RAX], old, min(previous, size))

    def move(self, vm):
        dst, src, n = vm.regs[X.RDI], vm.regs[X.RSI], vm.regs[X.RDX]
        if n:
            self.mem.copy(dst, src, n)
        vm.regs[X.RAX] = dst

    def fill(self, vm):
        dst, byte, n = vm.regs[X.RDI], vm.regs[X.RSI] & 0xFF, vm.regs[X.RDX]
        self.mem.put_bytes(dst, bytes([byte]) * n)
        vm.regs[X.RAX] = dst

    def compare(self, vm):
        a, b, n = vm.regs[X.RDI], vm.regs[X.RSI], vm.regs[X.RDX]
        diff = next((p - q for p, q in zip(self.mem.bytes_at(a, n), self.mem.bytes_at(b, n)) if p != q), 0)
        vm.regs[X.RAX] = diff & X.MASK[8]

    # -- one call ------------------------------------------------------------
    def run(self, data: bytes) -> tuple[int, str]:
        self.mem.reset()
        self.live, self.cursor = {}, X.HEAP_BASE + 0x2000
        out, de, buf = X.HEAP_BASE, X.HEAP_BASE + 0x400, X.HEAP_BASE + 0x800
        self.mem.put_bytes(buf, data)
        # rmp-serde Deserializer<ReadRefReader<[u8]>>: +0x10 slice pointer, +0x18
        # remaining length, +0x20 = 1 (no peeked marker), +0x22 depth budget.
        self.mem.put_bytes(de, bytes(0x40))
        self.mem.write(de + 0x10, 8, buf)
        self.mem.write(de + 0x18, 8, len(data))
        self.mem.write(de + 0x20, 1, 1)
        self.mem.write(de + 0x22, 2, 1024)
        self.vm.run(READER[0], {X.RDI: out, X.RSI: de})
        consumed = len(data) - self.mem.read(de + 0x18, 8)
        if self.mem.read(de + 0x10, 8) != buf + consumed:
            raise X.Halt("slice pointer and length disagree")
        return consumed, self.result(out)

    def string(self, at):
        cap, ptr, n = (self.mem.read(at + 8 * i, 8) for i in range(3))
        if n > cap or (cap and self.live.get(ptr) != cap):
            raise X.Halt("string at %#x does not own its buffer" % at)
        return self.mem.bytes_at(ptr, n) if n else b"", (ptr, cap) if cap else None

    def ring(self, at, slot):
        cap, ptr, head, n = (self.mem.read(at + 8 * i, 8) for i in range(4))
        if cap == TREE or n > cap:
            raise X.Halt("map at %#x is not a ring of %d entries" % (at, n))
        owned = [(ptr, cap * slot)] if cap else []
        return [ptr + slot * ((head + i) % cap) for i in range(n)], owned

    def result(self, out):
        if self.mem.read(out, 8) == 1 << 63:
            return self.error(out)
        owned = []
        fields = []
        for at in (0x00, 0x18):
            text, buf = self.string(out + at)
            owned += [buf] if buf else []
            fields.append(text.hex())
        fields.append(self.mem.bytes_at(out + 0x70, 20).hex())
        for tag in (0x84, 0x99):
            flag = self.mem.read(out + tag, 1)
            if flag not in (0, 1):
                raise X.Halt("option tag %d" % flag)
            fields.append(self.mem.bytes_at(out + tag + 1, 20).hex() if flag else "-")
        slots, buf = self.ring(out + 0x30, 16)
        owned += buf
        fields.append(";".join("%d:%d" % (self.mem.read(s, 8), self.mem.read(s + 8, 8)) for s in slots))
        slots, buf = self.ring(out + 0x50, 32)
        owned += buf
        entries = []
        for s in slots:
            root, height, n = (self.mem.read(s + 8 + 8 * i, 8) for i in range(3))
            if n and (height or self.mem.read(root + 0xE6, 2) != n):
                raise X.Halt("address set is not one leaf")
            if n:
                owned.append((root, 232))
            keys = [self.mem.bytes_at(root + 8 + 20 * i, 20).hex() for i in range(n)]
            entries.append("%d:%s" % (self.mem.read(s, 1), "+".join(keys)))
        fields.append(";".join(entries))
        if sorted(owned) != sorted(self.live.items()):
            raise X.Halt("live allocations %s are not the record's %s" % (self.live, owned))
        names = ("name", "full", "dep", "orc", "fee", "oi", "sub")
        return "ok " + " ".join("%s=%s" % pair for pair in zip(names, fields))

    def error(self, out):
        tag = self.mem.read(out + 8, 1)
        if tag in (5, 6):
            text, buf = self.string(out + 0x10)
            if sorted(self.live.items()) != ([buf] if buf else []):
                raise X.Halt("error leaves allocations %s" % self.live)
            return "err%d %s" % (tag, text.decode())
        if self.live:
            raise X.Halt("error leaves allocations %s" % self.live)
        if tag in (0, 1):
            repr_ = self.mem.read(out + 0x10, 8)
            if repr_ & 3 == 3:  # std::io::Error bit-packed Simple(kind)
                return "err%d io kind=%d" % (tag, repr_ >> 32)
            if repr_ & 3:
                raise X.Halt("io error repr %#x" % repr_)
            ptr, n = self.mem.read(repr_, 8), self.mem.read(repr_ + 8, 8)
            kind = self.mem.read(repr_ + 16, 1)
            return "err%d io kind=%d %s" % (tag, kind, self.mem.bytes_at(ptr, n).decode())
        if tag == 2:
            cls, n = self.mem.read(out + 9, 1), self.mem.read(out + 10, 1)
            return "err2 marker=%02x" % cls + (" n=%d" % n if cls in (0x80, 0x90, 0xA0) else "")
        if tag == 4:
            return "err4 %d" % self.mem.read(out + 12, 4)
        if tag == 7:
            valid, has, length = self.mem.read(out + 0x10, 8), self.mem.read(out + 0x18, 1), self.mem.read(out + 0x19, 1)
            return "err7 valid_up_to=%d error_len=%s" % (valid, length if has else "-")
        return "err%d %s" % (tag, self.mem.bytes_at(out + 8, 0x20).hex())


# -- MessagePack builders ------------------------------------------------------
def s(b):
    b = b.encode() if isinstance(b, str) else b
    n = len(b)
    if n < 32:
        return bytes([0xA0 | n]) + b
    return (bytes([0xD9, n]) if n < 256 else b"\xda" + struct.pack(">H", n)) + b


def u(v):
    if v < 0x80:
        return bytes([v])
    for marker, fmt, top in ((0xCC, ">B", 1 << 8), (0xCD, ">H", 1 << 16), (0xCE, ">I", 1 << 32)):
        if v < top:
            return bytes([marker]) + struct.pack(fmt, v)
    return b"\xcf" + struct.pack(">Q", v)


def arr(items, wide=False):
    n = len(items)
    return (b"\xdc" + struct.pack(">H", n) if wide or n >= 16 else bytes([0x90 | n])) + b"".join(items)


def mp(pairs, wide=False):
    n = len(pairs)
    return (b"\xde" + struct.pack(">H", n) if wide or n >= 16 else bytes([0x80 | n])) + b"".join(k + v for k, v in pairs)


def addr(byte):
    return s("0x" + bytes([byte]).hex() * 20)


NIL, TRUE, FALSE = b"\xc0", b"\xc3", b"\xc2"
FIELDS = ["name", "full_name", "deployer", "oracle_updater", "fee_recipient", "asset_to_oi_cap", "sub_deployers"]
UNEXPECTED = [("nil", NIL), ("true", TRUE), ("false", FALSE), ("u5", u(5)), ("neg1", b"\xff"),
              ("f1.5", b"\xcb" + struct.pack(">d", 1.5)), ("str", s("abc")), ("bin", b"\xc4\x01a"),
              ("arr0", arr([])), ("map0", mp([]))]


def sub_entry(action, addrs):
    key = mp([(s("hip3Star"), s(action[5:]))]) if action.startswith("star.") else s(action)
    return arr([key, arr([addr(a) for a in addrs])])


def base(variant):
    if variant == 0:
        return [s("xyz"), s("XYZ dex"), addr(0x11), NIL, NIL, arr([]), arr([])]
    if variant == 1:
        return [s("xyz"), s("XYZ dex"), addr(0x11), addr(0x22), addr(0x33),
                arr([arr([u(1), u(500)]), arr([u(7), u(1 << 40)])]),
                arr([sub_entry("registerAsset", [0x44])])]
    return [s("n" * 40), s(""), s("ab" * 20), NIL, s("0x" + "CD" * 20),
            arr([arr([u(9), u(1)]), arr([u(2), u(3)]), arr([u(0), u(0)])]),
            arr([sub_entry("setOracle", [0x45, 0x44, 0x45]), sub_entry("star.order", [1]),
                 sub_entry("setFeeScale", []), sub_entry("registerAsset", [0x99])])]


def as_map(vals, names=FIELDS):
    return mp([(s(n), v) for n, v in zip(names, vals)])


def vectors():
    rows = []

    def add(name, data):
        rows.append((name, data))

    for v in range(3):
        vals = base(v)
        add("valid%d-array" % v, arr(vals))
        add("valid%d-array16" % v, arr(vals, wide=True))
        add("valid%d-map" % v, as_map(vals))
        add("valid%d-map16" % v, mp([(s(n), x) for n, x in zip(FIELDS, vals)], wide=True))
        add("valid%d-map-reversed" % v, mp([(s(n), x) for n, x in reversed(list(zip(FIELDS, vals)))]))
        add("valid%d-map-intkeys" % v, mp([(u(i), x) for i, x in enumerate(vals)]))
        add("valid%d-map-binkeys" % v, mp([(b"\xc4" + bytes([len(n)]) + n.encode(), x) for n, x in zip(FIELDS, vals)]))
        add("valid%d-map-alias" % v, as_map(vals, FIELDS[:4] + ["override_fee_recipient"] + FIELDS[5:]))
        add("valid%d-trailing" % v, arr(vals) + b"\x01\xc1")
    vals = base(1)
    for extra_name, extra in [("str", s("extra")), ("intkey7", u(7)), ("intkey200", u(200)),
                              ("bin", b"\xc4\x02zz"), ("case", s("Name")), ("prefix", s("nam"))]:
        payload = arr([mp([(s("a"), b"\xc4\x02ab")]), NIL, arr([arr([u(1)])]), s("deep")])
        add("unknown-key-" + extra_name, mp([(extra, payload)] + [(s(n), x) for n, x in zip(FIELDS, vals)]))
    for i, n in enumerate(FIELDS):
        add("map-missing-" + n, mp([(s(m), x) for j, (m, x) in enumerate(zip(FIELDS, vals)) if j != i]))
        pairs = [(s(m), x) for m, x in zip(FIELDS, vals)]
        pairs.insert(i + 1, (s(n), vals[i]))
        add("map-duplicate-" + n, mp(pairs))
        add("map-duplicate-int-" + n, mp([(s(m), x) for m, x in zip(FIELDS, vals)] + [(u(i), vals[i])]))
    add("map-duplicate-alias", as_map(vals) + b"")  # placeholder replaced below
    rows[-1] = ("map-duplicate-alias", mp([(s(n), x) for n, x in zip(FIELDS, vals)] + [(s("override_fee_recipient"), addr(0x55))]))
    add("map-empty", mp([]))
    add("map-required-only", as_map(vals[:3]))
    for drop in range(3):
        add("map-required-only-missing-" + FIELDS[drop], mp([(s(n), x) for j, (n, x) in enumerate(zip(FIELDS[:3], vals)) if j != drop]))
    for n in range(10):
        add("array-len%d" % n, arr((vals + [u(9), u(9), u(9)])[:n]))
    for i, n in enumerate(FIELDS):
        for tag, value in UNEXPECTED:
            changed = list(vals)
            changed[i] = value
            add("type-%s-%s-array" % (n, tag), arr(changed))
            add("type-%s-%s-map" % (n, tag), as_map(changed))
    for tag, value in UNEXPECTED[:8] + [("ext", b"\xd4\x01\x02")]:
        add("envelope-" + tag, value)
    add("envelope-empty-input", b"")
    for tag, key in [("nil", NIL), ("true", TRUE), ("neg1", b"\xff"), ("f1.5", b"\xcb" + struct.pack(">d", 1.5)),
                     ("arr0", arr([])), ("map0", mp([]))]:
        add("key-" + tag, mp([(key, u(1))] + [(s(n), x) for n, x in zip(FIELDS, vals)]))
    address_forms = [("upper", s("0x" + "AB" * 20)), ("noprefix", s("ab" * 20)), ("0X", s("0X" + "ab" * 20)),
                     ("odd", s("0x" + "a" * 39)), ("empty", s("")), ("long", s("0x" + "ab" * 21)),
                     ("short", s("0x1234")), ("badhex-first", s("0x" + "zz" * 20)), ("badhex-last", s("0x" + "ab" * 19 + "ag")),
                     ("badhex-noprefix", s("ab" * 10 + "g" + "a" * 19)), ("bin20", b"\xc4\x14" + bytes([0x11] * 20)),
                     ("bin19", b"\xc4\x13" + bytes([0x11] * 19)), ("bin21", b"\xc4\x15" + bytes([0x11] * 21)),
                     ("arr20", arr([u(0x11)] * 20)), ("arr20-u8", arr([b"\xcc\xee"] * 20)), ("arr19", arr([u(0x11)] * 19)),
                     ("arr21", arr([u(0x11)] * 21))]
    for i in (2, 3, 4):
        for tag, value in address_forms:
            changed = list(vals)
            changed[i] = value
            add("address-%s-%s" % (FIELDS[i], tag), arr(changed))
    for tag, value in [("bin-utf8", b"\xc4\x03abc"), ("bin-invalid", b"\xc4\x02\xff\xfe"), ("str-invalid", b"\xa2\xff\xfe"),
                       ("str8", s("n" * 40)), ("str16", s("m" * 300)), ("utf8-multibyte", s("été"))]:
        changed = list(vals)
        changed[0] = value
        add("name-" + tag, arr(changed))
    oi_forms = [("map", mp([(u(9), u(1)), (u(2), u(3))])), ("map-dup", mp([(u(1), u(2)), (u(1), u(5))])),
                ("array-dup", arr([arr([u(1), u(2)]), arr([u(1), u(5)])])), ("short-pair", arr([arr([u(1)])])),
                ("long-pair", arr([arr([u(1), u(2), u(3)])])), ("int-elem", arr([u(3)])),
                ("u64max", arr([arr([b"\xcf" + b"\xff" * 8, b"\xcf" + b"\xff" * 8])])),
                ("key-i8", arr([arr([b"\xd0\x05", u(2)])])), ("val-i8", arr([arr([u(1), b"\xd0\x05"])])),
                ("val-neg", arr([arr([u(1), b"\xd0\xfb"])])), ("key-neg", arr([arr([b"\xff", u(2)])])),
                ("key-nil", arr([arr([NIL, u(2)])])), ("key-str", arr([arr([s("abc"), u(2)])])),
                ("key-arr", arr([arr([arr([]), u(2)])])), ("val-nil", arr([arr([u(1), NIL])])),
                ("val-str", arr([arr([u(1), s("abc")])])), ("val-arr", arr([arr([u(1), arr([])])])),
                ("many", arr([arr([u(k), u(k * 7)]) for k in (5, 3, 11, 1, 8, 2, 13)]))]
    for tag, value in oi_forms:
        changed = list(vals)
        changed[5] = value
        add("oi-" + tag, arr(changed))
    sub_forms = [("map", mp([(s("setOracle"), arr([addr(1)])), (mp([(s("hip3Star"), s("cancel"))]), arr([]))])),
                 ("map-dup", mp([(s("setOracle"), arr([])), (s("setOracle"), arr([addr(2)]))])),
                 ("array-dup", arr([sub_entry("setOracle", []), sub_entry("setOracle", [3])])),
                 ("alias-dup", arr([sub_entry("setDeployerFees", []), sub_entry("setFeeScale", [3])])),
                 ("short", arr([arr([s("setOracle")])])), ("set-nil", arr([arr([s("setOracle"), NIL])])),
                 ("bad-address", arr([arr([s("setOracle"), arr([s("0x12")])])])),
                 ("unknown-action", arr([sub_entry("foo", [1])])), ("unknown-star", arr([sub_entry("star.bogus", [1])])),
                 ("dup-address", arr([sub_entry("haltTrading", [7, 7, 6])])),
                 ("int-elem", arr([u(3)]))]
    for name in ["registerAsset", "setOracle", "insertMarginTable", "setFeeRecipient", "haltTrading", "setMarginTableIds",
                 "setOpenInterestCaps", "setFundingMultipliers", "setMarginModes", "setDeployerFees", "setFeeScale",
                 "setFundingInterestRates", "disableDex", "setPerpAnnotation", "migrateDexQuoteToken", "setFundingClamps"] + \
            ["star." + n for n in ["modifyApproval", "modifyBackstopLiquidatorApproval", "setReduceOnly", "cancel",
                                   "cancelAll", "order", "sendAsset", "setOracle"]]:
        sub_forms.append(("action-" + name, arr([sub_entry(name, [0x21])])))
    for tag, value in sub_forms:
        changed = list(vals)
        changed[6] = value
        add("sub-" + tag, arr(changed))
    for v in (1, 2):
        for form, data in (("array", arr(base(v))), ("map", as_map(base(v)))):
            for cut in range(len(data)):
                add("truncated%d-%s-%d" % (v, form, cut), data[:cut])
    names = [n for n, _ in rows]
    if len(names) != len(set(names)):
        raise SystemExit("duplicate vector names")
    return rows


def oracle_rows(reader: Reader):
    out = []
    for name, data in vectors():
        consumed, result = reader.run(data)
        out.append((name, data.hex(), str(consumed), result))
    return out


def load_oracle():
    rows = []
    for line in ORACLE.read_text(encoding="utf-8").splitlines()[1:]:
        rows.append(tuple(line.split("\t")))
    return rows


def check_extent():
    start, end = IMG.exact_fde(READER[0])
    if (start, end) != READER:
        raise SystemExit("FDE extent %#x..%#x" % (start, end))


# Single-byte code patches inside the reader, each expected to change at least
# one non-truncation row: (description, VA, original bytes at VA, offset, new byte).
MUTATIONS = [
    ("Ok-tag test after the name string read: cmpb $0x9 -> $0x8", 0x1AF4C71, "4180fe09", 3, 0x08),
    ("invalid_length(1) argument: movl $0x1,%esi -> $0x2", 0x1AF5673, "be01000000", 1, 0x02),
    ("short-array test: cmpl $0x3,%r12d -> $0x2", 0x1AF647D, "4183fc03", 3, 0x02),
    ("missing-field name length: movq $0x9,0x68(%rsp) -> $0x8", 0x1AF5ED5, "48c744246809000000", 5, 0x08),
    ("duplicate-field name length: movq $0x8,0x68(%rsp) -> $0x7", 0x1AF728D, "48c744246808000000", 5, 0x07),
]


def self_test(oracle):
    base_rows = {r[0]: r for r in oracle}
    sample = [r for r in vectors() if not r[0].startswith("truncated")]
    failures = 0
    for desc, va, original, at, byte in MUTATIONS:
        raw = bytes.fromhex(original)
        if IMG.blob[IMG.offset(va):IMG.offset(va) + len(raw)] != raw or not READER[0] <= va < READER[1]:
            raise SystemExit("original bytes differ for %r" % desc)
        reader = Reader(patches={va + at: byte})
        changed = 0
        for name, data in sample:
            try:
                consumed, result = reader.run(data)
                row = (name, data.hex(), str(consumed), result)
            except (X.Halt, X.EvidenceError, X.Panicked, KeyError):
                row = None
            changed += row != base_rows[name]
        print("mutation %-62s changed %3d of %d rows" % (desc, changed, len(sample)))
        failures += changed == 0
    return failures


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()
    check_extent()
    print("target %s reader FDE [%#x, %#x)" % (X.SHA256, READER[0], READER[1]))
    if args.write:
        rows = oracle_rows(Reader())
        ORACLE.write_text("name\tinput\tconsumed\tresult\n" + "".join("\t".join(r) + "\n" for r in rows), encoding="utf-8")
        print("wrote %d rows" % len(rows))
    if args.check:
        rows = oracle_rows(Reader())
        expected = load_oracle()
        bad = [(a, b) for a, b in zip(rows, expected) if a != b]
        if bad or len(rows) != len(expected):
            for a, b in bad[:10]:
                print("MISMATCH", a, b)
            raise SystemExit("%d of %d rows differ" % (len(bad), len(expected)))
        oks = sum(r[3].startswith("ok") for r in rows)
        print("check ok: %d vectors (%d ok, %d err) agree with oracle.tsv" % (len(rows), oks, len(rows) - oks))
    if args.self_test:
        failures = self_test(load_oracle())
        if failures:
            raise SystemExit("%d mutation controls changed nothing" % failures)
        print("self-test ok")


if __name__ == "__main__":
    main()
