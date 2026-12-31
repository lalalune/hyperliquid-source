#!/usr/bin/env python3
"""RE-012 #3911: replay the two #115 frame-read polls with scripted poll_read results.

RPC reader 0x5ab4390 and listener reader 0x2b788e0. The pinned node #115 bytes are interpreted
offline by tools/x86_115.py; the binary is never executed. Each poll, its read futures, the Instant
subtraction 0x5c84210, the timeout error builder, the timer drops and the LZ4 decoder 0x477f8c0 with
its overlap copy 0x477e5c0 run as #115 code. The socket (0x5cdfa50), the clock (0x5c842e0), the Tokio
timer entry poll (0x5ce94c0), the runtime handle lookup (0x5cf2b50), allocation, formatting, error
boxing and the critical-alert sink (0x150b310) are scripted boundaries whose inputs are recorded.

    python3 verify.py            # regenerate vectors.tsv and records.json, compare with the retained copies
    python3 verify.py --write    # rewrite the retained copies
    python3 verify.py --self-test  # also require every byte-patch control to change the observations
"""

import hashlib
import json
import pathlib
import struct
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import x86_115 as X  # noqa: E402

POLL_READ = 0x5CDFA50
INSTANT_NOW = 0x5C842E0
LZ4 = 0x477F8C0
LZ4_REAL = {0x477E5C0}
LZ4_ERR_HEADER, LZ4_ERR_LIMIT, LZ4_ERR_DECOMPRESS = 0x4775F10, 0x4775B40, 0x477E770
SHARED_REAL = {0x5C84210, 0x5CF1CE0, LZ4} | LZ4_REAL
READERS = {
    # entry, #115 functions run as code, (io::Error -> error, String -> error, &str -> error) boundaries
    "rpc": {"entry": 0x5AB4390,
            "real": {0x5AB3A50, 0x5AA9050, 0x5A52490, 0x5A423A0, 0x5A47120, 0x5A462F0, 0x5A47790, 0x5A466A0},
            "errors": (0x4ECE740, 0x4ECE230, 0x4ECE1F0)},
    "listener": {"entry": 0x2B788E0,
                 "real": {0x2B780D0, 0x2B698F0, 0x2B41590, 0x2A9E950, 0x2ABC7E0, 0x2AA8CA0, 0x2AA91E0,
                          0x2AAA0E0, 0x2AAA730},
                 "errors": (0x2A026D0, 0x2A02000, 0x2A02070)},
}
# GOT slot -> what the relocation resolves to (checked against .rela.dyn below).
SLOT_TARGETS = {
    0x64DF598: 0x6355900,  # zeroed allocation, called as (1, size)
    0x64DF4A0: 0x635DE30,  # sized free
    0x64E0F70: 0x15ED960,  # Duration from f64 seconds
    0x64E0848: 0x5CF2B50,  # runtime handle lookup
    0x64E1358: 0x5CE94C0,  # timer entry poll
    0x64E0750: 0x5C700A0,  # io::Error::new(kind, &str)
    0x64DF6E8: 0x141E3A0,  # fmt::format
    0x64E0B18: 0x150B310,  # critical alert
    0x64E7790: LZ4,        # transform slot
    0x64E7798: 0x47855C0,  # LZ4 timing observer
    0x64DFE40: 0x5CEAFD0,  # timer entry cancel
    0x64E0178: 0x5CE9840,  # Elapsed Display
}
GLOB_SLOTS = {0x64DF508: "memcpy", 0x64DF568: "memmove", 0x64DF750: "memset"}
PANICS = {0x1681E80, 0x1681E60, 0x1680BD0, 0x16817E0, 0x1680CAB, 0x1681E40, 0x5CE86D0, 0x5CE8DA0,
          0x5CF1EE0, 0x141E264}

FUT = X.HEAP_BASE + 0x1000
OUT = X.HEAP_BASE + 0x1400
STREAM = X.HEAP_BASE + 0x1500
TRAFFIC = X.HEAP_BASE + 0x1700
CX = X.HEAP_BASE + 0x1800
HANDLE = X.HEAP_BASE + 0x2000
DESC = X.HEAP_BASE + 0x2800
FS_BASE = X.HEAP_BASE + 0x10000
TLS = FS_BASE - 0x1130
BUMP = X.HEAP_BASE + 0x20000
NICHE = 0x8000000000000000


def _strict_object_pairs_220_0034(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


class Machine(X.Machine):
    """x86_115 Machine plus the fs segment override used by Tokio's thread-local context."""

    def __init__(self, image, patches=None):
        super().__init__(image, patches)
        self.fs_rows = set()
        self.seg = 0
        machine = self

        class Cache(dict):
            def get(self, pc, default=None):
                row = dict.get(self, pc)
                if row is None and machine.read_code(pc, 1)[0] == 0x64:
                    row = X.decode(machine.read_code, pc + 1)
                    machine.fs_rows.add(row.va)
                    self[pc] = row
                return row

        self.cache = Cache()

    def address(self, operand):
        return (super().address(operand) + self.seg) & X.MASK[8]

    def step(self, row):
        if row.op == "cvtsi2sd" and not self.encoding_rex(row) & 8:
            # 32-bit source form (cvtsi2sd xmm, dword): sign-extend the doubleword.
            value = self.get(row.b, 4)
            value = value - (1 << 32) if value & X.SIGN[4] else value
            self.set_low(row.a[1], X.to_bits(float(value)))
            return row.next
        self.seg = FS_BASE if row.va in self.fs_rows else 0
        try:
            return super().step(row)
        finally:
            self.seg = 0


def f64(bits):
    return struct.unpack("<d", struct.pack("<Q", bits & X.MASK[8]))[0]


def elapsed_text(image):
    """0x5ce9840 is `lea rsi,[rip+d]; mov edx,n; jmp write_str`: read the literal it passes."""
    code = image.blob[image.offset(0x5CE9840):image.offset(0x5CE9840) + 21]
    if code[:6] != bytes.fromhex("4889f7488d35") or code[10] != 0xBA or code[15:17] != b"\xff\x25":
        raise X.EvidenceError("unexpected Elapsed Display body: %s" % code.hex())
    literal = 0x5CE984A + struct.unpack_from("<i", code, 6)[0]
    size = struct.unpack_from("<I", code, 11)[0]
    at = image.offset(literal)
    return image.blob[at:at + size].decode()


def template(image, va):
    """Decode a compact format template: 0xC0 is a placeholder, other bytes prefix a literal."""
    out, at = [], image.offset(va)
    blob = image.blob
    while blob[at]:
        if blob[at] == 0xC0:
            out.append(None)
            at += 1
            continue
        n = blob[at]
        out.append(blob[at + 1:at + 1 + n].decode())
        at += 1 + n
    return out


# Listener copies of the argument formatters, keyed to the RPC copy with the same role. Each pair
# has the same FDE length (checked in check_fmt_roles); the role of each pair is an inference.
FMT_ROLES = {0x24A7C50: 0x5616320, 0x2600610: 0x582A220, 0x2600690: 0x5829BA0, 0x2600090: 0x582A1A0}


def check_fmt_roles(image):
    rows = []
    for copy, base in sorted(FMT_ROLES.items()):
        a, b = image.exact_fde(copy), image.exact_fde(base)
        if a[1] - a[0] != b[1] - b[0]:
            raise X.EvidenceError("formatter %#x and %#x differ in length" % (copy, base))
        rows.append({"listener": "%#x" % copy, "rpc": "%#x" % base, "bytes": a[1] - a[0]})
    return rows


class Run:
    def __init__(self, image, reader, case, patches=None):
        self.image = image
        self.reader = READERS[reader]
        self.case = case
        self.m = Machine(image, patches)
        self.cursor = BUMP
        self.events = []
        self.elapse = False
        self.errors = {}
        self.alerts = []
        self.observer = []
        self.frees = []
        self.allocs = []
        self.reads = []
        self.timer_polls = 0
        self.clock = 0
        self.setup()

    def alloc(self, n, zero=True):
        addr = self.cursor
        self.cursor = (addr + max(n, 16) + 15) & ~15
        if zero and n:
            self.m.memory.put_bytes(addr, bytes(n))
        return addr

    def token(self, kind, *detail):
        tok = 0x7E000000 + 0x100 * (len(self.errors) + 1)
        self.errors[tok] = (kind,) + detail
        return tok

    def setup(self):
        m = self.m
        rel = self.image.relative()
        got = self.image.named[".got"]
        for slot, target in rel.items():
            if got["address"] <= slot < got["address"] + got["size"]:
                m.memory.statics[slot] = target
        for slot, target in SLOT_TARGETS.items():
            if rel.get(slot) != target:
                raise X.EvidenceError("slot %#x resolves to %#x" % (slot, rel.get(slot, 0)))
        syms = dict(self.glob_names())
        for slot, name in GLOB_SLOTS.items():
            if syms.get(slot) != name:
                raise X.EvidenceError("slot %#x is %r" % (slot, syms.get(slot)))
            m.memory.statics[slot] = 0xF0000000 + slot
        m.real = frozenset(SHARED_REAL | self.reader["real"])
        io_to_error, string_to_error, str_to_error = self.reader["errors"]
        m.calls = {
            POLL_READ: self.poll_read, INSTANT_NOW: self.now, io_to_error: self.io_to_error,
            string_to_error: self.string_to_error, str_to_error: self.str_to_error,
            LZ4_ERR_HEADER: lambda mm: self.lz4_error(mm, "Header"),
            LZ4_ERR_LIMIT: lambda mm: self.lz4_error(mm, "Limit"),
            LZ4_ERR_DECOMPRESS: self.lz4_decompress_error,
        }
        m.slots = {
            0x6355900: self.calloc, 0x635DE30: self.free, 0x15ED960: self.from_secs_f64,
            0x5CF2B50: self.handle, 0x5CE94C0: self.timer_poll, 0x5C700A0: self.io_new,
            0x141E3A0: self.format, 0x150B310: self.alert, 0x47855C0: self.observe,
            0x5CEAFD0: self.unexpected("timer cancel"),
            0xF0000000 + 0x64DF508: self.memcpy, 0xF0000000 + 0x64DF568: self.memcpy,
            0xF0000000 + 0x64DF750: self.memset,
        }
        for va in PANICS:
            m.slots[va] = self.unexpected("panic %#x" % va)
        mem = m.memory
        mem.put_bytes(X.HEAP_BASE, bytes(0x20000))
        desc = self.case["desc"].encode()
        mem.put_bytes(DESC, desc)
        mem.write(STREAM + 0x60, 8, TRAFFIC)
        mem.write(TRAFFIC, 8, 1 << 32)
        mem.write(HANDLE, 8, 1 << 32)
        mem.write(TLS + 0x48, 1, 1)  # context thread-local already registered
        mem.write(TLS + 0x44, 1, 1)  # coop budget Some(128)
        mem.write(TLS + 0x45, 1, 128)
        mem.write(FUT + 0x00, 8, STREAM)
        mem.write(FUT + 0x08, 1, int(self.case["time_header"]))
        mem.write(FUT + 0x10, 8, DESC)
        mem.write(FUT + 0x18, 8, len(desc))
        mem.write(FUT + 0x20, 8, self.case["limit"])
        mem.write(FUT + 0x48, 1, 0)

    def glob_names(self):
        image = self.image
        dyn, dstr = image.named[".dynsym"], image.named[".dynstr"]
        for slot, kind, _, sym in image.relocations():
            if kind in (1, 6):
                name_at = struct.unpack_from("<I", image.blob, dyn["offset"] + 24 * sym)[0] + dstr["offset"]
                yield slot, image.blob[name_at:image.blob.index(b"\0", name_at)].decode()

    # --- scripted boundaries -------------------------------------------------
    def unexpected(self, what):
        def hook(m):
            raise X.Halt("unexpected call: " + what)
        return hook

    def poll_read(self, m):
        buf = m.regs[X.RDX]
        ptr, cap, filled = (m.memory.read(buf + off, 8) for off in (0, 8, 16))
        self.reads.append(cap - filled)
        if not self.events:
            raise X.Halt("script exhausted")
        kind, data = self.events[0]
        m.keep_rdx = True
        if kind == "p":
            self.events.pop(0)
            m.regs[X.RAX], m.regs[X.RDX] = 1, 0
        elif kind == "x":
            self.events.pop(0)
            m.regs[X.RAX], m.regs[X.RDX] = 0, self.token("io", "scripted")
        elif kind == "e":
            self.events.pop(0)
            m.regs[X.RAX], m.regs[X.RDX] = 0, 0
        else:
            n = min(len(data), cap - filled)
            m.memory.put_bytes(ptr + filled, data[:n])
            m.memory.write(buf + 16, 8, filled + n)
            if m.memory.read(buf + 24, 8) < filled + n:
                m.memory.write(buf + 24, 8, filled + n)
            if n == len(data):
                self.events.pop(0)
            else:
                self.events[0] = ("d", data[n:])
            m.regs[X.RAX], m.regs[X.RDX] = 0, 0

    def now(self, m):
        self.clock += 1_000_000
        m.keep_rdx = True
        m.regs[X.RAX], m.regs[X.RDX] = 1000 + self.clock // 10**9, self.clock % 10**9

    def from_secs_f64(self, m):
        value = f64(m.xmm[0])
        whole = int(value)
        m.keep_rdx = True
        m.regs[X.RAX], m.regs[X.RDX] = whole, round((value - whole) * 1e9)
        self.durations = getattr(self, "durations", []) + [value]

    def handle(self, m):
        m.keep_rdx = True
        m.regs[X.RAX], m.regs[X.RDX] = 0, HANDLE

    def timer_poll(self, m):
        self.timer_polls += 1
        m.regs[X.RAX] = 0 if self.elapse else 1

    def io_new(self, m):
        msg = m.memory.bytes_at(m.regs[X.RSI], m.regs[X.RDX]).decode()
        m.regs[X.RAX] = self.token("io_new", m.regs[X.RDI] & 0xFF, msg)

    def io_to_error(self, m):
        inner = self.errors.get(m.regs[X.RDI], ("?",))
        m.regs[X.RAX] = self.token("from_io", inner)

    def format(self, m):
        out, tpl, args = m.regs[X.RDI], m.regs[X.RSI], m.regs[X.RDX]
        m.memory.put_bytes(out, struct.pack("<QQQ", 0, 1, 0))
        self.last_format = (tpl, args)
        self.formats = getattr(self, "formats", []) + [tpl]

    def string_to_error(self, m):
        tpl, args = self.last_format
        m.regs[X.RAX] = self.token("format", tpl, self.render(tpl, args))

    def str_to_error(self, m):
        m.regs[X.RAX] = self.token("static_str", m.regs[X.RDI])

    def alert(self, m):
        tpl, args, loc = m.regs[X.RSI], m.regs[X.RDX], m.regs[X.RCX]
        where = self.image.location(loc, self.image.relative())
        self.alerts.append((tpl, "%s:%d:%d" % where, self.render(tpl, args)))
        m.regs[X.RAX] = 0

    def observe(self, m):
        self.observer.append((m.regs[X.RDI] - STREAM, m.regs[X.RSI], m.regs[X.RDX]))

    def lz4_error(self, m, kind):
        m.regs[X.RAX] = self.token("lz4", kind)

    def lz4_decompress_error(self, m):
        p = m.memory.read(m.regs[X.RDI], 8)
        tag = m.memory.read(p, 8)
        m.regs[X.RAX] = self.token("lz4", "Decompress", tag)

    def calloc(self, m):
        if m.regs[X.RDI] != 1:
            # the LZ4 decoder allocates through the same slot as (size, ...)
            pass
        size = m.regs[X.RSI]
        addr = self.alloc(size)
        self.allocs.append(size)
        m.regs[X.RAX] = addr

    def free(self, m):
        self.frees.append(m.regs[X.RSI])

    def memcpy(self, m):
        dst, src, n = m.regs[X.RDI], m.regs[X.RSI], m.regs[X.RDX]
        if n:
            m.memory.put_bytes(dst, m.memory.bytes_at(src, n))
        m.regs[X.RAX] = dst

    def memset(self, m):
        dst, val, n = m.regs[X.RDI], m.regs[X.RSI] & 0xFF, m.regs[X.RDX]
        if n:
            m.memory.put_bytes(dst, bytes([val]) * n)
        m.regs[X.RAX] = dst

    def render(self, tpl, args):
        """Render the observed template with the observed argument values (decimal for integers)."""
        pieces = template(self.image, tpl)
        values = []
        index = 0
        for piece in pieces:
            if piece is None:
                arg = args + 16 * index
                ptr, fmt = self.m.memory.read(arg, 8), self.m.memory.read(arg + 8, 8)
                values.append(self.argument(ptr, fmt))
                index += 1
        text, at = "", 0
        for piece in pieces:
            if piece is None:
                text += values[at]
                at += 1
            else:
                text += piece
        return text

    def argument(self, ptr, fmt):
        mem = self.m.memory
        fmt = FMT_ROLES.get(fmt, fmt)
        if fmt == 0x5616320:  # <&str as Display>
            return mem.bytes_at(mem.read(ptr, 8), mem.read(ptr + 8, 8)).decode()
        if fmt == 0x582A220:  # limited display of a nested fmt::Arguments
            sptr, word = mem.read(ptr, 8), mem.read(ptr + 8, 8)
            if word & 1:  # static-str form: (pointer, length << 1 | 1)
                return mem.bytes_at(sptr, word >> 1).decode()
            return "<args>"
        if fmt == 0x5829BA0:  # limited adapter over &&str; inner 0x5615af0 rendered as str Debug (inference)
            s = mem.read(ptr, 8)
            text = mem.bytes_at(mem.read(s, 8), mem.read(s + 8, 8)).decode()
            return '"%s"' % text.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")
        if fmt == 0x582A1A0:  # limited Debug of &integer, decimal (inference from the numeric diagnostic)
            return str(mem.read(mem.read(ptr, 8), 8))
        if fmt == 0x5CE9840:  # <Elapsed as Display>: one write_str of a fixed literal
            return elapsed_text(self.image)
        return "<fmt %#x>" % fmt

    # --- driver --------------------------------------------------------------
    def poll(self, events, elapse):
        self.events = list(events)
        self.elapse = elapse
        self.reads = []
        before = self.m.memory.read(TRAFFIC + 0x10, 8)
        self.m.run(self.reader["entry"], {X.RDI: OUT, X.RSI: FUT, X.RDX: CX})
        if self.events:
            raise X.Halt("poll left scripted reads unconsumed: %r" % self.events)
        word0, word1, word2 = (self.m.memory.read(OUT + 8 * i, 8) for i in range(3))
        state = self.m.memory.read(FUT + 0x48, 1)
        requested = self.m.memory.read(TRAFFIC + 0x10, 8)
        if word0 == NICHE + 1:
            status = "P"
            result = None
        elif word0 == NICHE:
            status = "R"
            result = ("err",) + self.describe(word1)
        else:
            status = "R"
            data = self.m.memory.bytes_at(word1, word2) if word2 else b""
            result = ("ok", data.hex())
        return {
            "status": status, "state": state, "reads": self.reads, "requested": requested - before,
            "result": result,
        }

    def describe(self, tok):
        kind = self.errors.get(tok)
        if kind is None:
            return ("unknown", hex(tok))
        if kind[0] == "from_io":
            inner = kind[1]
            if inner[0] == "io_new":
                return ("io", "kind%d" % inner[1], inner[2])
            return ("io", "scripted", "")
        if kind[0] == "format":
            return ("message", kind[2], "")
        if kind[0] == "lz4":
            return ("lz4",) + tuple(str(x) for x in kind[1:]) + ("",) * (2 - len(kind[1:]))
        return tuple(str(x) for x in kind)


def parse_script(script):
    polls = []
    for chunk in script.split("|"):
        elapse = chunk.startswith("T")
        body = chunk[1:] if elapse else chunk
        events = []
        for token in filter(None, body.split(";")):
            if token in ("p", "e", "x"):
                events.append((token, b""))
            else:
                events.append(("d", bytes.fromhex(token)))
        polls.append((events, elapse))
    return polls


def lz4_block(payload):
    """Size-prepended LZ4 block holding only literals (independent encoder)."""
    n = len(payload)
    token = min(n, 15) << 4
    out = bytes([token])
    if n >= 15:
        rest = n - 15
        while rest >= 255:
            out += b"\xff"
            rest -= 255
        out += bytes([rest])
    return struct.pack("<I", n) + out + payload


def frame(length, marker, body=b""):
    return (struct.pack(">I", length) + bytes([marker]) + body).hex()


GOOD = lz4_block(b"hello frame")
CASES = [
    # name, time_header, desc, limit, script
    ("raw_whole", 0, "peer", 16, frame(3, 0, b"abc")),
    ("raw_header_then_body", 0, "peer", 16, frame(4, 0) + ";" + b"wxyz".hex()),
    ("split_header_pending", 0, "peer", 16, "0000;p|00;p|0400;" + b"wx".hex() + ";p|" + b"yz".hex()),
    ("split_body_pending", 0, "", 16, frame(6, 0) + ";" + b"ab".hex() + ";p|" + b"cd".hex() + ";p|p|" + b"ef".hex()),
    ("zero_length_raw", 0, "peer", 16, frame(0, 0)),
    ("zero_length_limit_zero", 0, "peer", 0, frame(0, 0)),
    ("zero_length_lz4", 0, "peer", 16, frame(0, 1)),
    ("limit_exact", 0, "peer", 4, frame(4, 0, b"1234")),
    ("over_limit_by_one", 0, "peer", 4, frame(5, 0)),
    ("over_limit_max_len", 0, "a\nb", 11_000_000, frame(0xFFFFFFFF, 0)),
    ("over_limit_after_pending", 0, "rpc", 2, "000000;p|0300"),
    ("eof_empty", 0, "peer", 16, "e"),
    ("eof_in_header", 0, "peer", 16, "0000;e"),
    ("eof_in_body", 0, "peer", 16, frame(4, 0) + ";" + b"ab".hex() + ";e"),
    ("io_error_in_header", 0, "peer", 16, "00;x"),
    ("io_error_in_body", 0, "peer", 16, frame(4, 0) + ";x"),
    ("lz4_ok", 0, "peer", 64, frame(len(GOOD), 1, GOOD)),
    ("lz4_ok_split", 0, "peer", 64, frame(len(GOOD), 1) + ";" + GOOD[:5].hex() + ";p|" + GOOD[5:].hex()),
    ("lz4_underfilled", 0, "peer", 64, frame(9, 1, struct.pack("<I", 10) + bytes([0x40]) + b"ABCD")),
    ("lz4_zero_offset", 0, "peer", 64,
     frame(11, 1, struct.pack("<I", 10) + bytes([0x40]) + b"ABCD" + struct.pack("<H", 0))),
    ("lz4_declared_over_limit", 0, "peer", 8, frame(5, 1, struct.pack("<I", 9) + b"\x00")),
    ("lz4_short_prefix", 0, "peer", 16, frame(3, 1, b"\x01\x00\x00")),
    ("marker_two_is_raw", 0, "peer", 16, frame(len(GOOD), 2, GOOD)),
    ("marker_ff_is_raw", 0, "peer", 16, frame(2, 0xFF, b"\x10A")),
    ("body_timeout", 0, "peer", 16, frame(4, 0) + ";p|Tp"),
    ("body_timeout_after_progress", 0, "peer", 16, frame(4, 0) + ";" + b"ab".hex() + ";p|Tp"),
    ("timed_header_ok", 1, "peer", 16, frame(2, 0, b"hi")),
    ("timed_header_split", 1, "peer", 16, "000000;p|0200;p|" + b"hi".hex()),
    ("timed_header_timeout", 1, "peer", 16, "0000;p|Tp"),
    ("timed_header_eof", 1, "peer", 16, "000000;e"),
    ("timed_header_over_limit", 1, "lim", 1, frame(2, 0)),
]

# Byte-patch controls: each changes #115 bytes on the replayed paths; sites are (va, old, new).
CONTROLS = {
    "rpc": [
        ("limit_compare_inclusive", [(0x5AB4C03, "83", "87")]),        # jae -> ja at the length/limit test
        ("marker_compare", [(0x5AB4DA0, "01", "02")]),                 # cmp bpl,1 -> cmp bpl,2
        ("header_len_5", [(0x5AB4736, "05", "04")]),                   # header read length 5 -> 4
        ("chunk_cap", [(0x5AB56FC, "00093d00b900093d00", "02000000b902000000")]),  # chunk cap 4,000,000 -> 2
        ("header_bswap_skip", [(0x5AB4820, "410fce", "909090")]),      # big-endian length swap removed
        ("read_exact_eof_kind", [(0x5AB3AF4, "25", "15")]),            # UnexpectedEof (37) -> 21
        ("read_exact_pending_code", [(0x5AB3B24, "02", "01")]),        # Pending return code 2 -> 1
        ("timed_header_bypass", [(0x5AB43F6, "84", "85")]),            # je -> jne on the +0x08 header-timer byte
    ],
    "listener": [
        ("limit_compare_inclusive", [(0x2B79044, "83", "87")]),
        ("marker_compare", [(0x2B791C9, "01", "02")]),
        ("header_len_5", [(0x2B78116, "05", "04"), (0x2B78123, "05", "04")]),
        ("chunk_cap", [(0x2B799F8, "00093d00b900093d00", "02000000b902000000")]),
        ("header_bswap_skip", [(0x2B78228, "0fc9", "9090")]),
        ("header_eof_kind", [(0x2B781CC, "25", "15")]),
        ("body_eof_kind", [(0x2B69A19, "25", "15")]),
        ("header_pending_tag", [(0x2B78207, "02", "01")]),
        ("timed_header_bypass", [(0x2B78946, "84", "85")]),
    ],
}


def run_case(image, reader, case, patches=None):
    name, time_header, desc, limit, script = case
    run = Run(image, reader, {"time_header": time_header, "desc": desc, "limit": limit}, patches)
    polls = []
    for events, elapse in parse_script(script):
        polls.append(run.poll(events, elapse))
        if polls[-1]["status"] == "R":
            break
    return {
        "reader": reader, "case": name, "time_header": time_header, "desc": desc, "limit": limit, "script": script,
        "polls": polls, "alerts": run.alerts, "observer": run.observer, "frees": sorted(run.frees),
        "durations": getattr(run, "durations", []), "timer_polls": run.timer_polls,
        "fs_sites": sorted("%#x" % (va - 1) for va in run.m.fs_rows),
        "steps": run.m.steps, "seen": run.m.seen,
    }


def tsv_rows(records):
    """One row per case. Text columns (desc, result, alerts) are UTF-8 hex so no escaping is needed."""
    rows = ["reader\tcase\ttime_header\tdesc_hex\tlimit\tscript\tpolls\tresult_hex\talerts_hex\tobserver"]
    for rec in records:
        polls = ",".join("%s%d:%s:%d" % (p["status"], p["state"], "+".join(map(str, p["reads"])), p["requested"])
                         for p in rec["polls"])
        result = rec["polls"][-1]["result"]
        result = "pending" if result is None else "\x1f".join(str(x) for x in result)
        alerts = "\x1e".join(a[2] for a in rec["alerts"])
        observer = "|".join("%d:%d" % (o[1], o[2]) for o in rec["observer"])
        rows.append("\t".join([rec["reader"], rec["case"], str(rec["time_header"]), rec["desc"].encode().hex(),
                               str(rec["limit"]), rec["script"], polls, result.encode().hex(),
                               alerts.encode().hex(), observer]))
    return "\n".join(rows) + "\n"


def linear(image, start, end):
    """Instruction starts of [start, end); an fs-prefixed instruction is decoded after its prefix."""
    machine = Machine(image)
    starts, va = [], start
    while va < end:
        starts.append(va)
        row = machine.cache.get(va) or X.decode(machine.read_code, va)
        va = row.next
    if va != end:
        raise X.EvidenceError("linear decode overran %#x" % end)
    return starts


def observations(image, reader, patches=None):
    out = []
    for case in CASES:
        try:
            out.append(run_case(image, reader, case, patches))
        except (X.Halt, X.Panicked, X.EvidenceError) as error:
            out.append({"reader": reader, "case": case[0], "halt": str(error)})
    return out


def comparable(records):
    return [{k: v for k, v in r.items() if k not in ("seen", "steps")} for r in records]


def run_controls(image, reader, base):
    controls = []
    for name, sites in CONTROLS[reader]:
        patches = {}
        for va, old, new in sites:
            old, new = bytes.fromhex(old), bytes.fromhex(new)
            at = image.offset(va)
            if image.blob[at:at + len(old)] != old:
                raise SystemExit("control %s: bytes at %#x are %s" % (name, va, image.blob[at:at + len(old)].hex()))
            patches.update({va + i: b for i, b in enumerate(new)})
        mutated = comparable(observations(image, reader, patches))
        changed = [b["case"] for b, m in zip(base, mutated) if b != m]
        controls.append({"reader": reader, "name": name,
                         "sites": [{"va": "%#x" % va, "old": old, "new": new} for va, old, new in sites],
                         "changed_cases": changed})
        print("control %-8s %-26s changed %d/%d cases" % (reader, name, len(changed), len(base)))
        if not changed:
            raise SystemExit("control %s/%s changed nothing" % (reader, name))
    return controls


def main():
    image = X.load_image()
    records, polls, controls = [], {}, []
    for reader, spec in READERS.items():
        rows = observations(image, reader)
        halted = [r for r in rows if "halt" in r]
        for r in halted:
            print("HALT", reader, r["case"], r["halt"])
        if halted:
            raise SystemExit(1)
        seen = set().union(*(r["seen"] for r in rows))
        start, end = image.exact_fde(spec["entry"])
        listing = linear(image, start, end)
        executed = sum(1 for va in listing if va in seen)
        polls[reader] = {"entry": "%#x" % start, "end": "%#x" % end, "bytes": end - start,
                         "instructions": len(listing), "instructions_executed": executed,
                         "real_functions": ["%#x" % va for va in sorted(SHARED_REAL | spec["real"])],
                         "error_boundaries": ["%#x" % va for va in spec["errors"]]}
        base = comparable(rows)
        if "--self-test" in sys.argv or "--write" in sys.argv:
            controls += run_controls(image, reader, base)
        records += base
        print("%-8s cases=%d executed %d/%d poll instructions" % (reader, len(rows), executed, len(listing)))
    tsv = tsv_rows(records)
    doc = {
        "target": {"path": "artifacts/node/115/hl-node", "sha256": X.SHA256},
        "polls": polls,
        "formatter_pairs": check_fmt_roles(image),
        "scripted_boundaries": {"direct": ["%#x" % va for va in sorted([POLL_READ, INSTANT_NOW, LZ4_ERR_HEADER,
                                                                       LZ4_ERR_LIMIT, LZ4_ERR_DECOMPRESS])],
                                "slots": {"%#x" % s: "%#x" % t for s, t in sorted(SLOT_TARGETS.items())}},
        "cases": records,
        "controls": controls,
        "vectors_sha256": hashlib.sha256(tsv.encode()).hexdigest(),
    }
    text = json.dumps(doc, indent=1, sort_keys=True) + "\n"
    if "--write" in sys.argv:
        (HERE / "vectors.tsv").write_text(tsv)
        (HERE / "records.json").write_text(text)
    else:
        if (HERE / "vectors.tsv").read_text() != tsv:
            raise SystemExit("vectors.tsv differs from the replay")
        retained = json.loads((HERE / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_220_0034)
        if retained["cases"] != json.loads(json.dumps(records)):
            raise SystemExit("records.json cases differ from the replay")
        if controls and retained["controls"] != controls:
            raise SystemExit("records.json controls differ")
    print("cases=%d controls=%d vectors_sha256=%s" % (len(records), len(controls), doc["vectors_sha256"]))


if __name__ == "__main__":
    main()
