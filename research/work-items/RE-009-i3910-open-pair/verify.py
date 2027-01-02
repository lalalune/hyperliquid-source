#!/usr/bin/env python3
"""Static differential check of the two archive stores. No node execution."""
import argparse
import hashlib
import itertools
import json
import sys
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = Path.cwd()
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as x

SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
HEIGHT = 0x57C49F0
TX = 0x57C5120
STORES = {HEIGHT: 0x57C5120, TX: 0x57C58CF}
LOOKUP = {HEIGHT: 0x51EBD90, TX: 0x51EB7F0}
WRITER = {HEIGHT: 0x4E3C1E0, TX: 0x4E3AB60}
ENCODER = {HEIGHT: 0x57D00B0, TX: 0x5B57740}
# Additional complete FDE extents. Interpretation follows only actual calls.
NATIVE = {
    0x51EBD90: 0x51EC32E, 0x51EB7F0: 0x51EBD8E,  # entry
    0x57C4710: 0x57C4869, 0x57C4870: 0x57C48E9,  # prefix / seek key
    0x51B9AF0: 0x51B9B57, 0x4C439F0: 0x4C447CC,  # iterator drop / insertion
    0x5B3DF10: 0x5B3E0A6, 0x58287C0: 0x5828935,  # concat / write
    0x5B57740: 0x5B57852, 0x57D00B0: 0x57D0245,  # pair / uint
    0x57D0250: 0x57D03CD, 0x57D0510: 0x57D06A2,
    0x57D0750: 0x57D08DD, 0x57D08E0: 0x57D0A7A,
    0x57CE100: 0x57CE3DF, 0x57CEBA0: 0x57CEE7F,  # map / array
    0x57CF860: 0x57CFD11, 0x57D0B20: 0x57D0B6E,  # string / marker
    0x5963650: 0x5963739,  # grow
    0x57E1970: 0x57E1A3E,  # io error drop
}
SLOTS = {
    0x64DF480: (0x6355830, "malloc"),
    0x64DF588: (0x635A7A0, "realloc"),
    0x64DF4A0: (0x635DE30, "sdallocx"),
    0x64E0990: (0x1629690, "utc"),
    0x64E7390: (0x5D34A00, "create"),
    0x64E7398: (0x5D34A50, "put"),
    0x64E6F70: (0x5D34D60, "wo_create"),
    0x64E6F78: (0x5D34410, "write"),
    0x64E6F80: (0x5D3A910, "destroy"),
    0x64E6F88: (0x5D34DA0, "wo_destroy"),
    0x64E61A0: (0x5D34C90, "ro_create"),
    0x64E5BB8: (0x5D34520, "it_create"),
    0x64E5BB0: (0x5D34840, "seek"),
    0x64E20A8: (0x5D34810, "valid"),
    0x64E50E0: (0x5D348E0, "advance"),
    0x64E20B0: (0x5D34900, "key"),
    0x64E50A8: (0x5D347E0, "it_destroy"),
    0x64E5B88: (0x5D34D20, "ro_destroy"),
    0x64DF640: (0x141CA00, "lossy"),
}
IMPORTS = {
    0x64DF508: "memcpy", 0x64DF568: "memmove", 0x64DF698: "strlen",
    0x64DF9F8: "bcmp", 0x64DFB50: "memcmp", 0x64E20D8: "free",
}
H = x.HEAP_BASE
TABLE, RECORD, VALUE, PREFIX, ARC, DB = (H + i * 0x100 for i in range(6))
BATCH, RO, WO, IT, CERR, ROW = (H + i * 0x100 for i in range(6, 12))
ROOT_NODE, LEFT, RIGHT, START = (H + i * 0x400 for i in range(3, 7))
HIGH = 1 << 63
MAX = 2 * HIGH - 1
TIME = bytes(range(12))
KEY = bytes((i * 71 + 98) % 256 for i in range(32))
WIDTHS = [0, 1, 127, 128, 255, 256, 65535, 65536, 2**32 - 1, 2**32, HIGH, MAX]
ERR = (b"", b"", b"synthetic")

def cases():
    for entry, native_mode, prefix in ((HEIGHT, 22, b"En"), (TX, 21, b"Et")):
        def case(mode=native_mode, state="off", writer=-1, present=True, a=MAX, b=128,
                 namespace=prefix, fault="ok", error=0):
            return (entry, mode, state, writer, int(present), a, b, namespace, fault, error)

        for a, b in zip(WIDTHS, WIDTHS[::-1]):
            for namespace, writer in ((prefix, -1), (b"", 0), (b"\0\xff\x80", HIGH - 1)):
                yield case(a=a, b=b, namespace=namespace, writer=writer)
        for error, writer, present, state in itertools.product(
            range(3), (-HIGH, 0), (False, True), ("off", "fixed", "vacant")
        ):
            yield case(state=state, writer=writer, present=present, b=257, error=error)
        for mode in range(29):
            for state in ("off", "empty", "fixed", "count", "vacant", "exact", "suffix"):
                yield case(mode, state, writer=0)
        for mode in (0, 1, native_mode, 23):
            for state in ("left", "right", "before", "after"):
                yield case(mode, state, writer=-HIGH)
            for fault, state in itertools.product(("first", "grow"), ("off", "empty", "fixed")):
                yield case(mode, state, writer=0, fault=fault)

def inputs(case):
    entry, mode, state, writer, present, a, b, prefix, fault, error = case
    return "\t".join(map(str, [hex(entry), mode, state, writer, present, a, b, prefix.hex(), fault, error]))

class Observed(x.Machine):
    def step(self, row):
        self.run_info.pc = row.va
        entry = self.run_info.entry
        if row.va == LOOKUP[entry]:
            assert self.regs[x.RSI] == TABLE + 32
            assert self.memory.bytes_at(self.regs[x.RDX], 32) == KEY
        if row.va == ENCODER[entry]:
            if entry == HEIGHT:
                serializer = self.regs[x.RSI]
                assert self.regs[x.RDX] == self.memory.read(VALUE, 8)
            else:
                serializer = self.regs[x.RDX]
                assert self.regs[x.RSI] == VALUE
            flags = self.memory.read(serializer + 8, 4)
            assert flags in (0x400, 0x1000400)
            assert self.memory.read(serializer + 12, 1) == 0
            buf = self.memory.read(serializer, 8)
            assert [self.memory.read(buf + i, 8) for i in (0, 8, 16)] == [0, 1, 0]
            self.run_info.events.append("M" if flags == 0x1000400 else "A")
        if row.va == 0x58287C0:
            assert self.regs[x.RSI] == ARC + 16
            assert self.regs[x.RDX] == BATCH
        return super().step(row)

class Compiled(Observed):
    """Interpret a raw STT_FUNC at a synthetic address. No body bytes are edited.

    Each compiler RELA is a *contract* with the same external boundary as the
    target. A PLT32 site gets a logical destination in the decoded instruction.
    Each GOTPCREL use reads an entry from synthetic memory at its untouched
    RIP+0. Unexercised OOM and unwind boundaries must fail closed.
    """
    BASE = 0x18000000

    def bind(self, entry, record):
        self.body = bytes.fromhex(record["body_hex"])
        assert hashlib.sha256(self.body).hexdigest() == record["sha256"]
        self.direct = {}
        self.reached = set()
        self.fields = set()
        direct = {
            "clock": 0x5C842E0, "entry": LOOKUP[entry], "concat": 0x5B3DF10,
            "journal": WRITER[entry], "DB::write": 0x58287C0, "io_drop": 0x57E1970,
            "write_uint": 0x57D00B0, "pair": 0x5B57740,
        }
        got = {
            "rocksdb_writebatch_create": 0x64E7390, "rocksdb_writebatch_put": 0x64E7398,
            "rocksdb_writebatch_destroy": 0x64E6F80, "Utc::now": 0x64E0990,
            "memcmp": 0x64DFB50, "memcpy": 0x64DF508, "malloc": 0x64DF480,
            "sdallocx": 0x64DF4A0,
        }
        for off, label, symbol, kind, addend in record["fields"]:
            end = self.BASE + off + 4
            assert addend == -4 and self.body[off:off+4] == bytes(4)
            assert end not in self.fields
            self.fields.add(end)
            if kind == 4:
                assert self.body[off-1] == 0xE8
                if label in direct:
                    self.direct[end] = direct[label]
                else:
                    assert label in ("_Unwind_Resume", "vecs_drop")
            else:
                assert kind == 9
                if label in got:
                    self.memory.statics[end] = self.memory.statics[got[label]]
                else:
                    assert label == "handle_error"

    def read_code(self, va, count):
        i = va - self.BASE
        if 0 <= i < len(self.body):
            return self.body[i:i + count]
        return super().read_code(va, count)

    def run(self, entry, args, stack=()):
        return super().run(self.BASE, args, stack)

    def step(self, row):
        if self.BASE <= row.va < self.BASE + len(self.body):
            if row.op == "call":
                assert row.next in self.direct and row.target in (row.next, self.direct[row.next])
                self.reached.add(row.next)
                row.target = self.direct[row.next]
            elif row.rip_at is not None:
                assert row.next in self.memory.statics and row.next in self.fields
                self.reached.add(row.next)
        return super().step(row)

class Runner:
    def __init__(self, image, patches=None, cls=Observed):
        self.m = m = cls(image, patches)
        m.run_info = self
        self.mem = mem = m.memory
        m.real = set(NATIVE)
        rel = image.relative()
        for slot, (target, name) in SLOTS.items():
            assert rel[slot] == target, hex(slot)
            mem.statics[slot] = target
            m.slots[target] = getattr(self, name)
        for i, (slot, name) in enumerate(IMPORTS.items()):
            marker = 0xF0000000 + 8 * i
            mem.statics[slot] = marker
            m.slots[marker] = getattr(self, name)

    def alloc(self, size):
        assert 0 < size <= 0x400, size
        at = self.bump
        self.bump += (size + 15) & ~15
        assert self.bump < H + 0x10000
        self.live[at] = size
        self.heap_events.append(('allocate', at - START, size))
        return at

    def malloc(self, m):
        size = m.regs[x.RDI]
        # fail only Vec growth in the serializer, never the outer vec![value]
        if self.fault == "first" and self.at_grow():
            self.failed = True
            m.regs[x.RAX] = 0
        else:
            at = m.regs[x.RAX] = self.alloc(size)
            if size == 8 and self.buffer is None and not self.reading and not self.at_grow():
                self.buffer = at

    def at_grow(self):
        return 0x5963650 <= self.pc < 0x5963739

    def realloc(self, m):
        old, size = m.regs[x.RDI], m.regs[x.RSI]
        if self.fault == "grow":
            self.failed = True
            m.regs[x.RAX] = 0
            return
        n = self.live.pop(old)
        self.heap_events.append(('grow', old - START, size))
        assert size > n
        at = m.regs[x.RAX] = self.alloc(size)
        self.mem.copy(at, old, n)

    def sdallocx(self, m):
        p, size = m.regs[x.RDI], m.regs[x.RSI]
        assert m.regs[x.RDX] == 0
        assert self.live.pop(p) == size, 'free size'
        self.heap_events.append(('free', p - START, size))
        if p == self.buffer:
            assert self.mem.read(p, 8) == VALUE
            self.buffer_freed = True

    def memcpy(self, m):
        dst, src, n = m.regs[x.RDI], m.regs[x.RSI], m.regs[x.RDX]
        if n:
            self.mem.copy(dst, src, n)
        m.regs[x.RAX] = dst

    memmove = memcpy

    def memcmp(self, m):
        a, b, n = m.regs[x.RDI], m.regs[x.RSI], m.regs[x.RDX]
        assert n == 32 and self.mem.bytes_at(a, n) == KEY, 'key width'
        self.compare(m)

    def compare(self, m):
        a, b, n = m.regs[x.RDI], m.regs[x.RSI], m.regs[x.RDX]
        l, r = self.mem.bytes_at(a, n), self.mem.bytes_at(b, n)
        m.regs[x.RAX] = ((l > r) - (l < r)) & 0xFFFFFFFF

    bcmp = compare

    def clock(self, m):
        assert m.regs[x.RDI] == 1
        m.regs[x.RAX], m.regs[x.RDX], m.keep_rdx = 1, 0, True

    def utc(self, m):
        self.mem.put_bytes(m.regs[x.RDI], TIME)
        m.regs[x.RAX] = m.regs[x.RDI]

    def emit(self, m):
        w, t, row = m.regs[x.RDI], m.regs[x.RSI], m.regs[x.RDX]
        assert w == TABLE + 72 and self.mem.bytes_at(t, len(TIME)) == TIME
        assert self.mem.bytes_at(row, 32) == KEY and self.mem.read(row + 32, 8) == VALUE
        self.events.append("J")

    def create(self, m):
        self.events.append("C")
        m.regs[x.RAX] = BATCH

    def put(self, m):
        batch, k, n, v, length = [m.regs[r] for r in (x.RDI, x.RSI, x.RDX, x.RCX, x.R8)]
        assert batch == BATCH and self.live[k] == n
        assert self.buffer in self.live and self.mem.read(self.buffer, 8) == VALUE
        assert (length and length <= self.live[v]) or (length == 0 and v == 1)
        self.key_data = self.mem.bytes_at(k, n).hex()
        self.val_data = self.mem.bytes_at(v, length).hex() if length else ""
        self.events.append("P")

    def destroy(self, m):
        assert m.regs[x.RDI] == BATCH
        self.events.append("D")

    def wo_create(self, m):
        m.regs[x.RAX] = WO

    def wo_destroy(self, m):
        assert m.regs[x.RDI] == WO
        self.write_done = True

    def write(self, m):
        assert (m.regs[x.RDI], m.regs[x.RSI], m.regs[x.RDX]) == (DB, WO, BATCH)
        err = m.regs[x.RCX]
        assert self.mem.read(err, 8) == 0
        if self.error:
            self.mem.put_bytes(CERR, ERR[self.error] + b"\0")
            self.mem.write(err, 8, CERR)
        self.events.append("W")

    def strlen(self, m):
        assert m.regs[x.RDI] == CERR
        m.regs[x.RAX] = len(ERR[self.error])

    def lossy(self, m):
        dst, p, n = m.regs[x.RDI], m.regs[x.RSI], m.regs[x.RDX]
        assert p == CERR and n == len(ERR[self.error])
        self.words(dst, HIGH, p, n)  # valid ASCII, borrowed Cow
        m.regs[x.RAX] = dst

    def free(self, m):
        assert m.regs[x.RDI] == CERR
        self.c_free = True

    def ro_create(self, m):
        self.reading = True
        m.regs[x.RAX] = RO

    def it_create(self, m):
        assert (m.regs[x.RDI], m.regs[x.RSI]) == (DB, RO)
        m.regs[x.RAX] = IT

    def seek(self, m):
        assert m.regs[x.RDI] == IT
        k = self.mem.bytes_at(m.regs[x.RSI], m.regs[x.RDX])
        assert k == self.full
        self.events.append("Q")
        self.pos = sum(row < k for row in self.rows)

    def valid(self, m):
        assert m.regs[x.RDI] == IT
        m.regs[x.RAX] = int(self.pos < len(self.rows))

    def key(self, m):
        assert m.regs[x.RDI] == IT
        row = self.rows[self.pos]
        self.mem.put_bytes(ROW, row)
        self.mem.write(m.regs[x.RSI], 8, len(row))
        m.regs[x.RAX] = ROW

    def advance(self, m):
        assert m.regs[x.RDI] == IT
        self.pos += 1

    def it_destroy(self, m):
        assert m.regs[x.RDI] == IT
        self.it_closed = True

    def ro_destroy(self, m):
        assert m.regs[x.RDI] == RO and self.it_closed
        self.reading = False

    def words(self, ptr, *values):
        for i, v in enumerate(values):
            self.mem.write(ptr + 8 * i, 8, v)

    def node(self, at, keys, tag=1, count=9):
        self.mem.write(at + 528, 8, 0)
        self.mem.write(at + 538, 2, len(keys))
        for i, k in enumerate(keys):
            self.mem.put_bytes(at + i * 32, k)
            self.words(at + 352 + i * 16, tag, count)

    def init_tree(self, state):
        self.words(TABLE + 8, 0, 0, 0)
        self.mem.write(TABLE, 4, int(state != "off"))
        if state in ("vacant", "off", "exact", "suffix"):
            return
        self.words(TABLE + 8, ROOT_NODE, 0, 1)
        if state in ("before", "after"):
            self.node(ROOT_NODE, [bytes([250 if state == "before" else 10]) * 32])
        elif state in ("left", "right"):
            self.words(TABLE + 8, ROOT_NODE, 1, 11)
            start = 95 if state == "left" else 90
            keys = [KEY if i == KEY[0] else bytes([i]) * 32 for i in range(start, start + 11)]
            self.node(ROOT_NODE, keys[5:6])
            self.words(ROOT_NODE + 544, LEFT, RIGHT)
            for i, node in enumerate((LEFT, RIGHT)):
                self.node(node, keys[6 * i:6 * i + 5])
                self.mem.write(node + 528, 8, ROOT_NODE)
                self.mem.write(node + 536, 2, i)
        else:
            self.node(ROOT_NODE, [KEY], {"empty": 0, "fixed": 1, "count": 2}[state], MAX)

    def result(self):
        n = self.mem.read(TABLE + 24, 8)
        if n == 0:
            return "-"
        root = self.mem.read(TABLE + 8, 8)
        nodes = [root]
        if self.mem.read(TABLE + 16, 8):
            nodes += [self.mem.read(root + 544 + 8 * i, 8) for i in range(2)]
        count = 0
        result = "-"
        for node in nodes:
            length = self.mem.read(node + 538, 2)
            assert length <= 11
            count += length
            keys = [self.mem.bytes_at(node + 32*i, 32) for i in range(length)]
            assert keys == sorted(set(keys))
            if KEY in keys:
                p = node + 352 + keys.index(KEY) * 16
                tag = self.mem.read(p, 8)
                size = self.mem.read(p + 8, 8)
                assert result == "-" and tag <= 2
                result = "0" if tag == 0 else f"{tag}:{size}"
        assert count == n
        return result

    def run(self, case):
        entry, mode, state, writer, present, a, b, prefix, self.fault, self.error = case
        self.entry = entry
        m = self.m
        m.calls = {0x5C842E0: self.clock, WRITER[entry]: self.emit}
        mem = self.mem
        m.seen.clear()
        m.unsupported_flags.clear()
        mem.reset(0x10000)
        self.live, self.events, self.bump = {}, [], START
        self.heap_events = []
        self.c_free = self.write_done = self.reading = self.it_closed = False
        self.failed = self.buffer_freed = False
        self.key_data = self.val_data = "-"
        self.buffer = self.pos = None
        self.full = prefix + KEY
        self.rows = []
        if state in ("exact", "suffix"):
            self.rows = [self.full + b"x", self.full + b"y", self.full[:-1] + b"\xff"]
            if state == "exact":
                self.rows.insert(0, self.full)
        self.init_tree(state)
        mem.put_bytes(PREFIX, prefix)
        self.words(TABLE + 32, len(prefix), PREFIX, len(prefix), ARC, mode, writer)
        self.words(ARC, 1, 1)
        self.words(ARC + 64, DB)
        mem.put_bytes(RECORD, KEY)
        self.words(RECORD + 32, VALUE if present else 0)
        self.words(VALUE, a, b)
        m.run(entry, {x.RDI: TABLE, x.RSI: RECORD})
        assert not self.reading and self.write_done == ("W" in self.events)
        assert self.c_free == (self.write_done and self.error != 0)
        assert self.buffer_freed == bool(present), 'value vector'
        assert self.failed == (self.fault != "ok")
        assert (LOOKUP[entry] in m.seen) == (present and state != "off"), 'tracking'
        assert (ENCODER[entry] in m.seen) == bool(present)
        assert (0x57E1970 in m.seen) == self.failed
        root = mem.read(TABLE + 8, 8)
        if root in self.live:
            assert self.live.pop(root) == 544
        assert not self.live, self.live
        return "\t".join(["".join(self.events), self.key_data, self.val_data, self.result()])

def check(image):
    for a, end in {**STORES, **NATIVE}.items():
        assert image.exact_fde(a) == (a, end), (hex(a), image.fde(a))
    assert {slot for slot, kind, _, _ in image.relocations()
            if kind == 6 and slot in IMPORTS} == IMPORTS.keys()


def controls(image, report):
    # Pair each mutation with one specific unmodified case. Compare an event,
    # an observed boundary argument, the BTree result or a rejected address.
    for entry, fields in (
        (HEIGHT, (0x57C4A22, 0x57C4A41, 0x57C4ACA, 0x57C4BC7, 0x57C4D22,
                  0x57C4DCF, 0x57C4E36, 0x57C4E64, 0x57C4E7E, 0x57C4EAD,
                  0x57C4F16, 0x57C4FC3)),
        (TX, (0x57C5152, 0x57C516E, 0x57C51EA, 0x57C52DC, 0x57C542E,
              0x57C54F9, 0x57C5587, 0x57C55B4, 0x57C55CB, 0x57C55FB,
              0x57C5666, 0x57C573E)),
    ):
        for at, (why, mode, state, mask) in zip(fields, (
            ("row gate", 0, "off", 1),
            ("tracking", 0, "empty", 1),
            ("key width", 0, "fixed", 1),
            ("count gate", 0, "exact", 1),
            ("writer gate", 0, "off", 1),
            ("encoder edge", 0, "off", 1),
            ("batch slot", 0, "off", 1),
            ("free size", 0, "off", 1),
            ("count mask", 0, "empty", 1),
            ("skip mask", 21, "empty", 0x20),
            ("format mask", 23, "off", 0x80),
            ("submit edge", 0, "off", 1),
        ), strict=True):
            c = next(c for c in report if c[:3] == (entry, mode, state))
            prior = image.blob[image.offset(at)]
            runner = Runner(image, {at: prior ^ mask})
            try:
                got = runner.run(c)
            except AssertionError as err:
                assert str(err) == {"row gate": "value vector"}.get(why, why), (why, err)
                reason = str(err)
            except x.Halt as err:
                assert why in ("encoder edge", "batch slot", "submit edge")
                assert "unmodelled" in str(err)
                reason = str(err)
            else:
                assert got != report[c], (hex(at), why)
                reason = "different trace"
            print(f"reject {entry:#x} {at:#x} xor {mask:#04x} {why}: {reason}")

def digest(data):
    return hashlib.sha256(data.encode("utf-8")).hexdigest()

def main():
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--cases", action="store_true")
    args = parser.parse_args()
    all_cases = list(cases())
    assert len(set(all_cases)) == len(all_cases) == 630
    case_data = "".join(inputs(c) + "\n" for c in all_cases)
    path = args.directory / "cases.tsv"
    if args.cases:
        path.write_text(case_data)
        return
    assert path.read_text() == case_data
    image = x.load_image(expected=SHA256)
    check(image)
    print(f"Linux x86-64 #115 {SHA256}")
    print(f"inputs {len(all_cases)} sha256 {digest(case_data)}")
    runner = Runner(image)
    report, heaps = {}, {}
    observed = set()
    for case in all_cases:
        try:
            report[case] = runner.run(case)
            heaps[case] = runner.heap_events
        except Exception:
            print("Failed input", inputs(case), runner.events)
            raise
        observed |= runner.m.seen
    for address, end in {**STORES, **NATIVE}.items():
        assert address in observed, hex(address)
        print(f"interpreted [{address:#x},{end:#x}) {sum(address <= va < end for va in observed)} distinct instruction starts")
    traces = "".join(line + "\n" for line in report.values())
    (args.directory / "target.tsv").write_text(traces)
    rust = (args.directory / "rust.tsv").read_text()
    for i, (t, r) in enumerate(zip(traces.splitlines(), rust.splitlines(), strict=True)):
        assert t == r, (inputs(all_cases[i]), t, r)
    assert traces == rust
    print("rust/target trace equality sha256", digest(traces))
    for entry in STORES:
        selected = [line.split("\t") for c, line in report.items() if c[0] == entry]
        events, keys, values, statuses = zip(*selected)
        print(f"{entry:#x} cases {len(selected)}, null {events.count('CWD')}, empty values {values.count('')}, "
              f"seek {sum('Q' in e for e in events)}, write {sum('W' in e for e in events)}, "
              f"destroy without write {sum('W' not in e for e in events)}")
    records = json.loads((args.directory / "records.json").read_text())
    assert records["target_sha256"] == SHA256
    exports = {}
    for item in records["stores"]:
        entry = int(item["target"]["start"], 16)
        compiled = Runner(image, cls=Compiled)
        compiled.m.bind(entry, item["rust"])
        hits = set()
        for case in all_cases:
            if case[0] == entry:
                exports[case] = compiled.run(case)
                assert exports[case] == report[case], inputs(case)
                assert compiled.heap_events == heaps[case], (inputs(case), compiled.heap_events, heaps[case])
                hits.update(compiled.m.seen)
        body_hits = sum(v >= Compiled.BASE for v in hits)
        print(f"Rust object {entry:#x} {body_hits} instruction starts, "
              f"{len(compiled.m.reached)}/{len(compiled.m.fields)} RELA sites reached")
    object_traces = "".join(exports[c] + "\n" for c in all_cases)
    assert object_traces == traces
    (args.directory / "objects.tsv").write_text(object_traces)
    print("Rust objects with shared callee contracts sha256", digest(object_traces))
    print('equal allocation, growth and sized-free sequences', len(heaps))
    controls(image, report)

if __name__ == "__main__":
    main()
