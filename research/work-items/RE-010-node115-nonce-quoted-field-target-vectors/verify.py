#!/usr/bin/env python3
"""RE-010 #3914: run the #115 quoted nonce-key field reader 0x1e3e180 with the strict scanner 0x5c56b60.

Every row is produced by the original #115 instructions of the reader, the strict string scanner and its
escape helpers, the fixed-width visitor 0x26fa2a0 and the hex decoder 0x2eabce0, run offline by the shared
interpreter tools/x86_115.py. The rows are compared with the independently authored
`node115_nonce_key_decode::quoted::read_key` by src/node115-nonce-key-decode/tests/quoted_target_vectors.rs.
The binary is never executed.

    python3 verify.py            re-derive vectors.tsv from the ELF, compare, run the patch controls
    python3 verify.py --write    rewrite vectors.tsv and verification.json
    python3 verify.py --rust     also run the Rust test and the corrupted-vector controls
"""
import hashlib
import json
import multiprocessing
import os
import pathlib
import random
import shutil
import subprocess
import sys
import tempfile
from concurrent.futures import ProcessPoolExecutor

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as x  # noqa: E402

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
ENTRY = 0x1E3E180
SCANNER_SLOT, SCANNER = 0x64E08F8, 0x5C56B60     # call *0x64e08f8 at 0x1e3e217
HEX_SLOT, HEX = 0x64E0BD0, 0x2EABCE0             # call *0x64e0bd0 in the visitor
GROW_SLOT, GROW_ONE = 0x64DF688, 0x141E080       # RawVec<u8>::grow_one, RELATIVE
# Executed from the ELF bytes; value = exact FDE end, checked by main().
REAL = {
    ENTRY: 0x1E3E2A3,      # quoted field reader
    SCANNER: 0x5C56DCB,    # strict string scanner, byte output
    0x5C567C0: 0x5C56919,  # skip to quote / backslash / control (SWAR words)
    0x5C569E0: 0x5C56A2A,  # its scalar tail
    0x5C55F50: 0x5C5610A,  # escape dispatcher
    0x5C56110: 0x5C565F6,  # \\u escape, strict flag in esi
    0x5C571D0: 0x5C572A5,  # four hex digits
    0x5C56600: 0x5C56652,  # scanner error into result tag 2
    0x5C56660: 0x5C566AF,  # error into {1, err}
    0x5C566B0: 0x5C566F6,  # error value
    0x5C56760: 0x5C567B1,  # four-digit error
    0x1D75420: 0x1D75486,  # peek error (EOF while parsing a value)
    0x2CF8390: 0x2CF83E5,  # fix_position
    0x1D77B20: 0x1D77B67,  # error at the current position
    0x26FA2A0: 0x26FA3A8,  # fixed-width visitor, kind 0
    HEX: 0x2EABED0,        # hex decoder
    GROW_ONE: 0x141E0DB,   # RawVec<u8>::grow_one
    0x5C57DF0: 0x5C57E7E,  # RawVec reserve
}
POSITION = 0x5C56920      # (input, length, index) -> (line, column): hooked, index recorded
SYNTAX_SLOT = 0x64E0B08   # RELATIVE 0x5c54800: box ErrorImpl {code, line, column}: hooked
INVALID_TYPE = 0x1D76FD0  # peek_invalid_type(de, visitor, expected): hooked, outside the model
INVALID_LENGTH, HEX_ERROR = 0x2CF1300, 0x2E31DA0
FINISH_GROW = (0x141E0E0, 0x5C57D00)  # allocator calls of grow_one and reserve: contract hooks
MEMCPY_SLOT, DEALLOC_SLOT = 0x64DF508, 0x64DF4A0
PANIC_SLOTS = (0x64DF520, 0x64DF570, 0x64DF620, 0x64DF848, 0x64DF4C0, 0x64DF498, 0x64DF870)
EXPECTED_TYPE, EXPECTED_LENGTH = 0x6424380, 0x64366F0
DE, DESC, OUT, INPUT = x.HEAP_BASE + 0x100, x.HEAP_BASE + 0x200, x.HEAP_BASE + 0x280, x.HEAP_BASE + 0x1000
ARENA, ARENA_END = x.HEAP_BASE + 0x20000, x.HEAP_BASE + 0x60000
USED = 0x60000
DANGLING = 1
HEXDIGITS = b"0123456789abcdefABCDEF"
KEY = b"0123456789abcdefABCDEF0123456789abcdef01"
SEED = 3914

# (address, original byte, patched byte, description). Each must change at least one row.
PATCHES = [
    (0x1E3E1AA + 1, 0x26, 0x24, "reader whitespace mask without TAB (bit 9)"),
    (0x1E3E1F4 + 3, 0x22, 0x27, "reader opening quote 0x22 -> 0x27"),
    (0x1E3E207 + 3, 0x10, 0x00, "reader clears scratch capacity instead of length"),
    (0x5C56BE3 + 2, 0x5C, 0x2F, "scanner backslash 0x5c -> 0x2f"),
    (0x5C56A0F + 3, 0x20, 0x10, "scalar tail control bound 0x20 -> 0x10"),
    (0x5C55FEC + 4, 0x0A, 0x0B, "escape n writes 0x0b"),
    (0x5C571E8 + 3, 0x03, 0x04, "four-digit EOF bound 3 -> 4"),
    (0x5C56155 + 2, 0xDC, 0xD8, "strict initial low-surrogate test 0xdc00 -> 0xd800"),
    (0x5C5620A + 1, 0x75, 0x55, "second surrogate escape letter u -> U"),
    (0x5C56C68, 0x74, 0x75, "borrowed result when scratch is empty -> when nonempty"),
    (0x5C56841 + 2, 0x22, 0x23, "SWAR quote pattern, byte lane 0: 0x22 -> 0x23"),
]


def require(test, message):
    if not test:
        raise SystemExit("verify failed: " + message)


class Reader:
    def __init__(self, image, patches=None):
        m = self.machine = x.Machine(image, patches)
        mem = self.mem = m.memory
        mem.statics.update(image.relative())   # what the loader writes into every RELATIVE slot
        m.real = frozenset(REAL)
        self.errors = {}
        self.events = []
        self.brk = ARENA
        self.last_index = None

        def fake(slot, hook):
            address = 0x7700000000 + 0x100 * len(m.slots)
            mem.statics[slot] = address
            m.slots[address] = hook

        def position(cpu):
            require(cpu.regs[x.RDI] == INPUT and cpu.regs[x.RSI] == self.length, "position input slice")
            self.last_index = cpu.regs[x.RDX]
            cpu.regs[x.RAX] = self.last_index + 1    # a nonzero line marks a positioned error
            cpu.regs[x.RDX] = 0
            cpu.keep_rdx = True

        def syntax(cpu):
            source, line = cpu.regs[x.RDI], cpu.regs[x.RSI]
            obj = self.alloc(0x28)
            if source in self.errors:            # fix_position re-wraps an unpositioned error
                desc = self.errors[source]
                require(desc[0] in ("len", "byte") and desc[-1] is None, "re-wrapped error kind")
                self.errors[obj] = desc[:-1] + (self.last_index,)
            else:
                self.errors[obj] = ("syntax", mem.read(source, 8), self.last_index)
            mem.write(obj, 8, 0)
            mem.write(obj + 0x18, 8, line)
            self.events.append("syntax")
            cpu.regs[x.RAX] = obj

        def invalid_type(cpu):
            require(cpu.regs[x.RDI] == DE and cpu.regs[x.RSI] == DESC and cpu.regs[x.RDX] == EXPECTED_TYPE,
                    "invalid-type arguments")
            obj = self.alloc(0x28)
            mem.write(obj + 0x18, 8, 1)          # positioned, so fix_position keeps it
            self.errors[obj] = ("type", mem.read(DE + 0x28, 8))
            self.events.append("type")
            cpu.regs[x.RAX] = obj

        def custom(desc):
            obj = self.alloc(0x28)
            mem.write(obj + 0x18, 8, 0)          # serde custom error: no position yet
            self.errors[obj] = desc + (None,)
            self.events.append(desc[0])
            return obj

        def invalid_length(cpu):
            require(cpu.regs[x.RDX] == EXPECTED_LENGTH, "length error expectation")
            cpu.regs[x.RAX] = custom(("len", cpu.regs[x.RDI]))

        def hex_error(cpu):
            at = cpu.regs[x.RDI]
            require(mem.read(at, 4) == 1, "hex error tag 1")
            cpu.regs[x.RAX] = custom(("byte", mem.read(at + 4, 4), mem.read(at + 8, 8)))

        def finish_grow(cpu):
            out, old_cap, old_ptr, new_cap = cpu.regs[x.RDI], cpu.regs[x.RSI], cpu.regs[x.RDX], cpu.regs[x.RCX]
            require(0 < new_cap < 0x10000 and new_cap > old_cap, "growth request")
            block = self.alloc(new_cap)
            if old_cap:
                mem.copy(block, old_ptr, old_cap)
            mem.write(out, 8, 0)
            mem.write(out + 8, 8, block)
            mem.write(out + 16, 8, new_cap)
            self.events.append("grow")

        def memcpy(cpu):
            dst, src, count = cpu.regs[x.RDI], cpu.regs[x.RSI], cpu.regs[x.RDX]
            if count:
                mem.copy(dst, src, count)
            cpu.regs[x.RAX] = dst

        def dealloc(cpu):
            require(cpu.regs[x.RDI] in self.errors and cpu.regs[x.RSI] == 0x28, "only replaced errors are freed")
            self.events.append("free")

        def panic(cpu):
            raise x.Panicked("panic slot")

        for target, hook in ((POSITION, position), (INVALID_TYPE, invalid_type), (INVALID_LENGTH, invalid_length),
                             (HEX_ERROR, hex_error)) + tuple((f, finish_grow) for f in FINISH_GROW):
            m.calls[target] = hook
        fake(SYNTAX_SLOT, syntax)
        fake(MEMCPY_SLOT, memcpy)
        fake(DEALLOC_SLOT, dealloc)
        for slot in PANIC_SLOTS:
            fake(slot, panic)

    def alloc(self, size):
        block = self.brk
        self.brk += (size + 0x2F) & ~0xF
        require(self.brk <= ARENA_END, "arena exhausted")
        return block

    def run(self, data, cursor0, prefix, cap):
        mem = self.mem
        mem.reset(USED)
        self.brk, self.errors, self.events, self.last_index = ARENA, {}, [], None
        self.length = len(data)
        buf = self.alloc(cap) if cap else DANGLING
        if prefix:
            mem.put_bytes(buf, prefix)
        for offset, value in ((0, cap), (8, buf), (0x10, len(prefix)), (0x18, INPUT), (0x20, len(data)),
                              (0x28, cursor0)):
            mem.write(DE + offset, 8, value)
        for offset, value in ((0, 0), (8, OUT), (16, 20)):
            mem.write(DESC + offset, 8, value)
        mem.put_bytes(OUT, bytes(20))
        if data:
            mem.put_bytes(INPUT, data)
        rax = self.machine.run(ENTRY, {x.RDI: DE, x.RSI: DESC})
        rdx = self.machine.regs[x.RDX]
        require(mem.bytes_at(INPUT, len(data)) == data if data else True, "input unchanged")
        require([mem.read(DESC + o, 8) for o in (0, 8, 16)] == [0, OUT, 20], "descriptor unchanged")
        require(mem.read(DE + 0x18, 8) == INPUT and mem.read(DE + 0x20, 8) == len(data), "slice unchanged")
        cursor = mem.read(DE + 0x28, 8)
        s_cap, s_ptr, s_len = (mem.read(DE + o, 8) for o in (0, 8, 0x10))
        require(s_len <= s_cap and (s_cap or s_ptr == DANGLING), "scratch length within capacity")
        scratch = mem.bytes_at(s_ptr, s_len) if s_len else b""
        if rax == 0:
            require(not self.errors, "success after an error constructor")
            result = "ok:" + mem.bytes_at(OUT, 20).hex()
        else:
            require(rax == 1 and rdx in self.errors, "error return pair")
            desc = self.errors[rdx]
            if desc[0] == "syntax":
                result = "syntax:%d@%d" % (desc[1], desc[2])
            elif desc[0] == "type":
                result = "type@%d" % desc[1]
            elif desc[0] == "len":
                result = "len:%d@%d" % (desc[1], desc[2])
            else:
                result = "byte:%02x:%d@%d" % desc[1:]
        return result, cursor, scratch


def esc(text):
    return text.encode("latin-1")


def cases():
    """(input, initial cursor, initial scratch prefix, initial scratch capacity)."""
    key = b'"' + KEY + b'"'
    # 1. Every lead byte, exactly as the crate's unit test ([0, lead] from cursor 1) and before a key.
    for lead in range(256):
        yield bytes([0, lead]), 1, b"\x07", 1
        yield bytes([lead]) + key + b",", 0, b"", 0
    # 2. Every byte after a backslash, at one word offset, plus selected escapes at offsets 0..17.
    for value in range(256):
        yield b'"' + KEY[:20] + b"\\" + bytes([value]) + KEY[21:] + b'"]', 0, b"", 0
    for offset in range(18):
        for escape in (b"\\t", b"\\n", b"\\r", b"\\b", b"\\f", b"\\/", b'\\"', b"\\\\", b"\\u0061", b"\\q"):
            yield b'"' + KEY[:offset] + escape + KEY[offset + 1:] + b'"', 0, b"", 8
    # 3. Every raw byte at positions 0, 7, 8, 15 and 39 of the field.
    for pos in (0, 7, 8, 15, 39):
        for value in range(256):
            body = bytearray(KEY)
            body[pos] = value
            yield b'"' + bytes(body) + b'"', 0, b"", 0
    # 3b. Bytes 0x00..0x22 and 0x5c as the last byte of 41..47-byte fields ending the input, so that the
    # byte lies in the scalar tail 0x5c569e0 after the eight-byte words of 0x5c567c0.
    for length in range(41, 48):
        for value in list(range(0x23)) + [0x5C]:
            yield b'"' + (KEY + KEY)[:length - 1] + bytes([value]) + b'"', 0, b"", 0
    # 4. Every byte at the first and last digit of a \\u escape.
    for digit in (0, 3):
        for value in range(256):
            hexes = bytearray(b"0061")
            hexes[digit] = value
            yield b'"0x\\u' + bytes(hexes) + KEY[3:] + b'"', 0, b"", 0
    # 5. Surrogates, short escapes and code-point widths.
    explicit = [  # "~" stands for a backslash
        '"~uD83D~uDE00' + "0" * 36 + '"', '"~uDC00' + "0" * 39 + '"', '"~uD800"', '"~uD800x"', '"~uD800~n"',
        '"~uD800~u0041"', '"~uD800~uD800~uDC00"', '"~uDBFF~uDFFF"', '"~uD800~u', '"~uD800~uDC0', '"~uD800~~',
        '"~uD800', '"~u', '"~u0', '"~u00', '"~u004', '"~', '"~u00e9' + "0" * 38 + '"',
        '"~u0800' + "0" * 37 + '"', '"~uFFFF"', '"~u0000"', '"~u0030~u0078' + KEY.decode() + '"',
        '"0~u0078' + KEY.decode() + '"', '"' + "~u0020" * 40 + '"', '"~u0009~u000a~u000d~u0020' + KEY.decode()[4:] + '"',
        '"' + "~t" * 40 + '"', '"0x' + "~n" * 40 + '"', '""', '"0x"', '"0X' + KEY.decode() + '"',
        '"~uD83D~uDE00"', '"~uDFFF"', '"~uDBFF~u005C"', '"~uD800~uE000"', '"~uD800~uDBFF"',
    ]
    for text in explicit:
        yield text.replace("~", chr(92)).encode("ascii"), 0, b"", 0
    # 6. Every prefix of escaped and raw keys, from a nonzero cursor with a stale scratch prefix.
    long_field = esc(' \t\r\n"0\\u0078a\\tb1234567890123456789012345678901234567", "x"]')
    for end in range(len(long_field) + 1):
        yield long_field[:end], 0, b"\xff\xfe", 3
    raw_field = b'..  "' + KEY + b'" ,'
    for end in range(2, len(raw_field) + 1):
        yield raw_field[:end], 2, b"\x01", 64
    # 7. Whitespace, cursor and scratch-capacity variants of one valid field.
    for ws in (b"", b" ", b"\t", b"\n", b"\r", b" \t\r\n" * 8, b"\x0b", b"\x0c", b"\xa0"):
        for cap, prefix in ((0, b""), (1, b"\x07"), (8, b"abc"), (64, b"x" * 64)):
            yield ws + b'"0x\\u0061' + KEY[1:] + b'"', 0, prefix, cap
    # 8. Seeded mixtures.
    rnd = random.Random(SEED)
    atoms = [bytes([c]) for c in HEXDIGITS] * 6 + [b" ", b"\t", b"\n", b"\r", b"\\t", b"\\n", b"\\r", b"\\u0030",
             b"\\u0041", b"\\u0020", b"\\uD800\\uDC00", b"\\uDC00", b"\\u12", b"\\x", b"\\/", b'\\"', b"\\\\",
             b"\x00", b"\x1f", b"\x7f", b"\x80", b"\xff", b"\xc3\xa9", b'"', b"\\"]
    for n in range(700):
        body = b"".join(rnd.choice(atoms) for _ in range(rnd.randrange(30, 52)))
        lead = rnd.choice([b"", b" ", b"\t\n", b"\r "])
        tail = rnd.choice([b'"', b'"', b'",', b'"]', b""])
        prefix = rnd.choice([b"", b"\x07", b"zz"])
        cap = max(rnd.choice([0, 1, 8, 64]), len(prefix))
        yield lead + b'"' + (b"0x" if n % 3 == 0 else b"") + body + tail, 0, prefix, cap


def row(reader, case):
    data, cursor0, prefix, cap = case
    result, cursor, scratch = reader.run(data, cursor0, prefix, cap)
    return "%s\t%d\t%s\t%d\t%s\t%d\t%s" % (data.hex(), cursor0, prefix.hex(), cap, result, cursor, scratch.hex())


def table(image, patches=None):
    reader = Reader(image, patches)
    lines = ["input\tcursor0\tscratch0\tcap0\tresult\tcursor\tscratch"]
    for case in cases():
        try:
            lines.append(row(reader, case))
        except (x.Halt, x.Panicked, x.EvidenceError, SystemExit) as err:  # a patched run may break invariants
            if patches is None:
                raise
            lines.append("%s\thalt:%s" % (case[0].hex(), err))
    return "\n".join(lines) + "\n"


def summarize(text):
    kinds = {}
    for line in text.splitlines()[1:]:
        kind = line.split("\t")[4].split(":")[0].split("@")[0]
        kinds[kind] = kinds.get(kind, 0) + 1
    return kinds


IMAGE = None


def control(args):
    patch, committed = args
    va, before, after, what = patch
    image = IMAGE
    require(image.blob[image.offset(va)] == before, "patch site %#x (%s)" % (va, what))
    text = table(image, {va: after})
    changed = sum(a != b for a, b in zip(text.splitlines(), committed.splitlines()))
    return dict(va="%#x" % va, bytes="%02x->%02x" % (before, after), what=what, rows_changed=changed)


def rust(env_dir=None):
    env = dict(os.environ)
    if env_dir:
        env["NONCE_QUOTED_TARGET_VECTORS"] = str(env_dir)
    env.setdefault("CARGO_TARGET_DIR", str(ROOT / "work" / "target" / "nonce-key-decode"))
    cmd = ["cargo", "test", "--offline", "--locked", "--manifest-path",
           str(ROOT / "src/node115-nonce-key-decode/Cargo.toml"), "--features", "quoted",
           "--test", "quoted_target_vectors"]
    return subprocess.run(cmd, env=env, capture_output=True, text=True).returncode


# (result prefix, field to corrupt, what)
CORRUPTIONS = [("ok:", 4, "success key nibble"), ("syntax:", 5, "final cursor after a scanner error"),
               ("byte:", 6, "scratch after an escaped field"), ("type@", 4, "invalid-type position")]


def corrupt(lines, marker, field):
    for index, line in enumerate(lines):
        cols = line.split("\t")
        if index and cols[4].startswith(marker) and (field != 6 or cols[6]):
            if field == 4 and marker == "ok:":
                cols[4] = "ok:%x" % (int(cols[4][3], 16) ^ 1) + cols[4][4:]
            elif field == 4:
                head, at = cols[4].rsplit("@", 1)
                cols[4] = "%s@%d" % (head, int(at) + 1)
            elif field == 5:
                cols[5] = str(int(cols[5]) + 1)
            else:
                cols[6] = "%02x" % (int(cols[6][:2], 16) ^ 1) + cols[6][2:]
            lines[index] = "\t".join(cols)
            return index
    raise SystemExit("verify failed: no row to corrupt for " + marker)


def main():
    image = x.load_image(expected=TARGET)
    require(hashlib.sha256(image.blob).hexdigest() == TARGET, "target digest")
    for start, end in REAL.items():
        require(image.exact_fde(start) == (start, end), "FDE extent %#x" % start)
    extents = {"%#x" % s: "%#x" % image.exact_fde(s)[1] for s in sorted(REAL)}
    rel = image.relative()
    require(rel[SCANNER_SLOT] == SCANNER and rel[HEX_SLOT] == HEX and rel[GROW_SLOT] == GROW_ONE
            and rel[SYNTAX_SLOT] == 0x5C54800, "slot relocations")
    text = table(image)
    if "--write" in sys.argv:
        (HERE / "vectors.tsv").write_text(text)
    require((HERE / "vectors.tsv").read_text() == text, "vectors.tsv differs from the re-derived vectors")
    global IMAGE
    IMAGE = image
    with ProcessPoolExecutor(max_workers=4, mp_context=multiprocessing.get_context("fork")) as pool:
        controls = list(pool.map(control, [(p, text) for p in PATCHES]))
    for c in controls:
        require(c["rows_changed"] > 0, "patch control not detected: " + c["what"])
    result = dict(target=TARGET, rows=len(text.splitlines()) - 1, kinds=summarize(text), fde_ends=extents,
                  patch_controls=controls)
    if "--rust" in sys.argv:
        require(rust() == 0, "Rust vector test fails on the committed vectors")
        checks = []
        for marker, field, what in CORRUPTIONS:
            tmp = pathlib.Path(tempfile.mkdtemp(prefix="quoted-vectors-", dir=ROOT / "work"))
            lines = text.splitlines()
            index = corrupt(lines, marker, field)
            (tmp / "vectors.tsv").write_text("\n".join(lines) + "\n")
            code = rust(tmp)
            shutil.rmtree(tmp)
            checks.append(dict(line=index, what=what, rust_test_exit=code))
            require(code != 0, "corrupted line %d (%s) accepted by the Rust test" % (index, what))
        result["rust_corruption_controls"] = checks
    out = json.dumps(result, indent=1, sort_keys=True) + "\n"
    if "--write" in sys.argv:
        (HERE / "verification.json").write_text(out)
    else:
        kept = json.loads((HERE / "verification.json").read_text())
        for key, value in result.items():
            require(kept.get(key) == value, "verification.json field %s differs" % key)
    print(out, end="")


if __name__ == "__main__":
    main()
