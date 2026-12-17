#!/usr/bin/env python3
"""Execute the node #115 code read 0x3d48830 with its decoder 0x3d484f0, alone,
under the folding adapter 0x43c8ec0 (GOT 0x64e6458) and under the twin
code-object preparations 0x433c5d0 / 0x433c700, and write exact vectors
(crosscheck/tests/emulated-code-reads.txt) that the crosscheck crate replays
through `src/node115-sstore-journaled` (`code_by_hash`, `prepare_code`).

Real #115 code (interpreted from the authenticated ELF by tools/x86_115.py,
never run natively): the read, the decoder, the adapter and both preparations.
Stubbed leaf callees, every argument checked: the key builder 0x3d47ec0, the
key view 0x3d9e820, the backend get 0x3d5e960, the value bytes 0x5d35050 and
release 0x5d35010 of a returned handle (GOT 0x64e61b0, 0x64e61b8), the codec
0x3916520, the hex encoder 0x4303530, the formatter 0x141e3a0 (GOT 0x64df6e8),
the error-kind drop 0x3d57fc0, the deallocator 0x635de30 (GOT 0x64df4a0) and
the initializer 0x435059c of the static at 0x64fdfc0 (GOT 0x64e6c78). The
scripted leaf results include words outside each leaf's own domain: backend
first words other than i64::MIN, absent-value words with high bits set, codec
first words whose bytes above the tag byte are set, a decoded object pointer
of zero, and every codec tag byte 0..=8, 10, 0x7f and 0xff.

The vectors record what the code did (a value outside the pools is written as
`x<hex>`), so that a code-byte control reaches the crate: the hash each run
keys the read with, the result, and the strong-count changes of the default
static and of every decoded object (each a real allocation holding one count).

    python3 emulate.py           # write the vectors
    python3 emulate.py --check   # regenerate, compare, run code-byte controls
"""
import argparse
import hashlib
import importlib.util
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
BASE = ROOT / "research/work-items/RE-011-node115-sstore-journaled-db/emulate.py"


def load_base():
    spec = importlib.util.spec_from_file_location("re11_journaled_db_emulate", BASE)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


B = load_base()
X = B.X
TESTS = HERE / "crosscheck/tests"
FILE = "emulated-code-reads.txt"

CODE_READ, CODE_DECODE, ADAPTER = 0x3D48830, 0x3D484F0, 0x43C8EC0
PREPS = (0x433C5D0, 0x433C700)
REAL = (CODE_READ, CODE_DECODE, ADAPTER) + PREPS
KEY, VIEW, BACKEND, CODEC, HEX, KIND_DROP = 0x3D47EC0, 0x3D9E820, 0x3D5E960, 0x3916520, 0x4303530, 0x3D57FC0
LAZY_INIT = 0x435059C
DEALLOC, VALUE_BYTES, RELEASE, FORMAT, ABORT, ARC_DROP = 0x635DE30, 0x5D35050, 0x5D35010, 0x141E3A0, 0x1680CAB, 0x5BDE820
DISPLAY_ERROR, DISPLAY_STRING, TEMPLATE = 0x5C3EE30, 0x3D39FD0, 0x4304A5
LAZY_SLOT, LAZY = 0x64E6C78, 0x64FDFC0
GOT = {0x64DF4A0: DEALLOC, 0x64E61B0: VALUE_BYTES, 0x64E61B8: RELEASE, 0x64DF6E8: FORMAT, 0x64DF4C0: ABORT,
       0x64E0A40: DISPLAY_ERROR, LAZY_SLOT: LAZY, 0x64E4FA8: ARC_DROP}
RECEIVER = 0x928                       # code reader in the state database
HANDLE = 0x7E0000C00                   # backend object: reader +0x18 -> +0x40
NICHE = 1 << 63
OBJECTS = 3                            # decoded code objects, allocated per run with a strong count at +0
OBJECT_COUNT = 1                       # strong count of each decoded object before a run (the codec's reference)
DEFAULT_COUNT = 1                      # strong count of the static default code before a run
KECCAK_EMPTY = bytes.fromhex(B.KECCAK_HEX)
# keccak256("") with byte 31 changed (bytes 0..16 equal) and with byte 0 changed (bytes 16..32 equal): the
# preparations compare both halves (pcmpeqb at 0x433c5ff / 0x433c607, pand at 0x433c60f; the twin at +0x130)
HASHES = (bytes(range(32)), b"\xff" * 32, KECCAK_EMPTY[:31] + b"\x71", b"\xc4" + KECCAK_EMPTY[1:])
# scripted leaf results
BACKEND_ERRORS = (0, 0x18, 0x7FFFFFFFFFFFFFFF, NICHE + 1, (1 << 64) - 1)   # first word (string capacity)
ABSENT = (0, 2, 0xFFFFFFFF, 1 << 32, 2 << 32 | 2)                          # second word, low dword != 1
PRESENT = (1, 0xFFFFFFFF << 32 | 1, 1 << 32 | 1)                           # second word, low dword == 1
CODEC_OK = (9, 0xFFFFFFFFFFFFFF09, 0x5E5E5E5E5E5E5E09, 0x109)              # codec first word, tag byte 9
KINDS = (0, 1, 2, 3, 4, 5, 6, 7, 8, 10, 0x7F, 0xFF)                        # codec tag byte other than 9
FILLERS = (0, 0x5E5E5E5E5E5E5E00)                                          # bytes above the tag byte
LENGTHS = (0, 0x21, 0x48, 0x100)                                           # value byte lengths
ONCE = (0, 3)                                                              # static state dword (0 skips init)


class Fail(Exception):
    pass


def require(condition, label):
    if not condition:
        raise Fail(label)


def outcomes():
    """Every scripted result of one read, as (token, script)."""
    rows = [("E%x" % w0, ("E", w0)) for w0 in BACKEND_ERRORS]
    rows += [("N%x" % w1, ("N", w1)) for w1 in ABSENT]
    i = 0
    for w1 in PRESENT:
        for word in CODEC_OK:
            length = LENGTHS[i % 4]
            rows.append(("P%x:%x/V%x.%d" % (w1, length, word, i % 3), ("P", w1, length, ("V", word, i % 3))))
            i += 1
        length = LENGTHS[i % 4]
        rows.append(("P%x:%x/V9.z" % (w1, length), ("P", w1, length, ("V", 9, None))))
        i += 1
        for kind in KINDS:
            for filler in FILLERS:
                word = filler | kind
                length = LENGTHS[i % 4]
                capf = 0x40 if i % 2 else 0
                kcap = (0x30 if i % 3 else 0) if kind in (5, 6) else 0
                rows.append(("P%x:%x/X%x.%x.%x" % (w1, length, word, capf, kcap),
                             ("P", w1, length, ("X", word, capf, kcap))))
                i += 1
    return rows


class Env:
    def __init__(self, image, patches=None):
        self.image = image
        self.m = X.Machine(image, patches)
        self.memory = self.m.memory
        self.memory.reset()
        rel = image.relative()
        for slot, target in GOT.items():
            require(rel.get(slot) == target, "relocation %#x -> %#x" % (slot, target))
            self.memory.statics[slot] = target
        self.m.real = frozenset(REAL)
        self.m.calls = {KEY: self.key, VIEW: self.view, BACKEND: self.backend, CODEC: self.codec, HEX: self.hex,
                        KIND_DROP: self.kind_drop, LAZY_INIT: self.lazy_init}
        self.m.slots = {DEALLOC: self.dealloc, VALUE_BYTES: self.value_bytes, RELEASE: self.release,
                        FORMAT: self.format, ABORT: self.forbidden, ARC_DROP: self.forbidden}
        self.used = X.HEAP_SIZE
        self.serial = 0

    def reset(self, scripts, hash_bytes, once=0):
        self.memory.reset(min(X.HEAP_SIZE, self.used + 0x100))
        self.arena = B.Arena(self.memory)
        self.scripts = list(scripts)
        self.hash = hash_bytes
        self.calls, self.trace, self.errors = [], [], {}
        self.inv = None
        self.db = self.arena.alloc(0x1300)
        inner = self.arena.alloc(0x50)
        self.memory.write(self.db + RECEIVER + 0x18, 8, inner)
        self.memory.write(inner + 0x40, 8, HANDLE)
        self.default = self.arena.alloc(0x20)
        self.memory.write(self.default, 8, DEFAULT_COUNT)
        self.objects = tuple(self.arena.alloc(0x20) for _ in range(OBJECTS))
        for obj in self.objects:
            self.memory.write(obj, 8, OBJECT_COUNT)
        self.memory.statics[LAZY] = self.default if once == 0 else 0
        self.memory.statics[LAZY + 8] = once

    def finish(self):
        self.used = self.arena.top - X.HEAP_BASE

    # stubs -----------------------------------------------------------------
    def forbidden(self, m):
        raise X.Halt("forbidden callee reached")

    def lazy_init(self, m):
        require(m.regs[X.RDI] == LAZY, "initializer receives the static")
        require(self.memory.statics[LAZY + 8] != 0, "initializer only when the state is nonzero")
        self.memory.statics[LAZY] = self.default
        self.memory.statics[LAZY + 8] = 0
        self.trace.append("init")

    def key(self, m):
        out, receiver, arg = m.regs[X.RDI], m.regs[X.RSI], m.regs[X.RDX]
        mem = m.memory
        require(receiver == self.db + RECEIVER, "key receiver")
        require(mem.bytes_at(arg, 32) == self.hash, "key: the code hash")
        require(self.scripts, "unscripted code read")
        token, script = self.scripts.pop(0)
        self.serial += 1
        cap = 0x40 if self.serial % 3 else 0
        ptr = self.arena.alloc(0x40)
        for i, word in enumerate((cap, ptr, 33)):
            mem.write(out + 8 * i, 8, word)
        self.inv = {"token": token, "script": script, "events": [], "vec": out, "owned": {"key": (ptr, cap)}}
        self.calls.append(self.inv)
        self.trace.append("C")

    def view(self, m):
        out, src, flag = m.regs[X.RDI], m.regs[X.RSI], m.regs[X.RDX] & 0xFFFFFFFF
        inv, mem = self.inv, m.memory
        require(src == inv["vec"] and flag == 2, "key view arguments")
        require([mem.read(src + 0x18 + 8 * i, 8) for i in range(3)] == [0, 1, 0], "empty vector after the key")
        for i, word in enumerate((0x5649455700000043, inv["owned"]["key"][0], 33)):
            mem.write(out + 8 * i, 8, word)
        inv["view"] = out
        inv["events"].append("view")

    def backend(self, m):
        out, handle, view = m.regs[X.RDI], m.regs[X.RSI], m.regs[X.RDX]
        inv = self.inv
        require(handle == HANDLE and view == inv["view"], "backend arguments")
        script = inv["script"]
        if script[0] == "E":
            ptr = self.arena.alloc(0x40)
            words = (script[1], ptr, 0x11)
            self.errors[ptr] = script[1]
            inv["string"] = words
        elif script[0] == "N":
            words = (NICHE, script[1], 0x7E0000D00)
        else:
            inv["pinned"] = self.arena.alloc(0x10)
            words = (NICHE, script[1], inv["pinned"])
        for i, word in enumerate(words):
            m.memory.write(out + 8 * i, 8, word)
        inv["events"].append("backend")

    def value_bytes(self, m):
        handle, length_at = m.regs[X.RDI], m.regs[X.RSI]
        inv, mem = self.inv, m.memory
        require(handle == inv.get("pinned"), "value bytes of the returned handle")
        require(mem.read(length_at, 8) == 0, "length slot zeroed before the call")
        length = inv["script"][2]
        data = self.arena.alloc(max(length, 1))
        mem.put_bytes(data, bytes((0xC0 + i) & 0xFF for i in range(length)))
        mem.write(length_at, 8, length)
        m.regs[X.RAX] = data
        inv["slice"] = (data, length)
        inv["events"].append("bytes")

    def codec(self, m):
        out, reader = m.regs[X.RDI], m.regs[X.RSI]
        inv, mem = self.inv, m.memory
        data, length = inv["slice"]
        require([mem.read(reader + 8 * i, 8) for i in range(4)] == [data, length, data, length], "codec reader slice")
        require((mem.read(reader + 0x20, 1), mem.read(reader + 0x22, 2), mem.read(reader + 0x24, 1)) == (1, 0x20, 0),
                "codec reader flags")
        result = inv["script"][3]
        mem.write(out, 8, result[1])
        if result[0] == "V":
            obj = 0 if result[2] is None else self.objects[result[2]]
            mem.write(out + 8, 8, obj)
            mem.write(out + 0x10, 8, 0x5E5E5E5E5E5E5E5E)
            mem.write(out + 0x18, 8, 0x5E5E5E5E5E5E5E5E)
        else:
            kind, kcap = result[1] & 0xFF, result[3]
            ptr = self.arena.alloc(0x40)
            payload = (kcap, ptr, 0x13) if kind in (5, 6) else (ptr, 0x7E0000E00 | kind, 0x13)
            for i, word in enumerate(payload):
                mem.write(out + 8 + 8 * i, 8, word)
            inv["payload"] = payload
            if kind in (5, 6):
                inv["owned"]["payload"] = (ptr, kcap)
        inv["events"].append("codec")

    def hex(self, m):
        out, data, length = m.regs[X.RDI], m.regs[X.RSI], m.regs[X.RDX]
        inv = self.inv
        require((data, length) == inv["slice"], "hex input: the value bytes")
        cap = 2 * length
        ptr = self.arena.alloc(max(cap, 1))
        for i, word in enumerate((cap, ptr, cap)):
            m.memory.write(out + 8 * i, 8, word)
        inv["hex"] = out
        inv["owned"]["hex"] = (ptr, cap)
        inv["events"].append("hex")

    def format(self, m):
        out, template, args = m.regs[X.RDI], m.regs[X.RSI], m.regs[X.RDX]
        inv, mem = self.inv, m.memory
        result = inv["script"][3]
        require(template == TEMPLATE, "format template")
        require(mem.read(mem.read(args, 8), 8) == result[1], "first argument: the codec error (tag word)")
        require((mem.read(args + 8, 8), mem.read(args + 0x10, 8), mem.read(args + 0x18, 8))
                == (DISPLAY_ERROR, inv["hex"], DISPLAY_STRING), "format arguments")
        capf = result[2]
        ptr = self.arena.alloc(0x40)
        for i, word in enumerate((capf, ptr, 0x2A)):
            mem.write(out + 8 * i, 8, word)
        self.errors[ptr] = capf
        inv["string"] = (capf, ptr, 0x2A)
        inv["events"].append("format")

    def kind_drop(self, m):
        at, inv = m.regs[X.RDI], self.inv
        require(tuple(m.memory.read(at + 8 * i, 8) for i in range(3)) == inv["payload"],
                "kind drop receives the error payload")
        inv["events"].append("kind-drop")

    def dealloc(self, m):
        ptr, size, flags = m.regs[X.RDI], m.regs[X.RSI], m.regs[X.RDX]
        require(flags == 0, "dealloc flags")
        if ptr in self.errors:
            require(size == self.errors.pop(ptr), "error string freed with its capacity")
            self.trace.append("fe")
            return
        for name, (owned, cap) in (self.inv["owned"].items() if self.inv else ()):
            if ptr == owned:
                require(size == cap, "%s freed with its capacity" % name)
                self.inv["events"].append("free-" + name)
                return
        self.trace.append("f?")

    def release(self, m):
        inv = self.inv
        require(m.regs[X.RDI] == inv.get("pinned"), "release of the returned handle")
        inv["events"].append("release")


def expected_events(inv):
    """Leaf calls of one read, in order, from its script (checked for every read)."""
    script = inv["script"]
    events = ["view"] + (["free-key"] if inv["owned"]["key"][1] else []) + ["backend"]
    if script[0] != "P":
        return events
    events += ["bytes", "codec"]
    result = script[3]
    if result[0] == "X":
        kind = result[1] & 0xFF
        events += ["hex", "format"] + (["free-hex"] if script[2] else [])
        if kind in (0, 1):
            events.append("kind-drop")
        elif kind in (5, 6) and result[3]:
            events.append("free-payload")
    return events + ["release"]


def check_reads(env):
    for inv in env.calls:
        require(inv["events"] == expected_events(inv), "read %s: leaf calls %s" % (inv["token"], inv["events"]))


def pointer_token(env, value):
    if value == env.default:
        return "D"
    if value in env.objects:
        return "F%d" % env.objects.index(value)
    return "x%x" % value


def run_read(env, row, hash_index):
    hash_bytes = HASHES[hash_index]
    env.reset([row], hash_bytes)
    mem = env.memory
    out, arg = env.arena.alloc(0x40), env.arena.alloc(0x20)
    mem.put_bytes(out, b"\xa5" * 0x40)
    mem.put_bytes(arg, hash_bytes)
    rax = env.m.run(CODE_READ, {X.RDI: out, X.RSI: env.db + RECEIVER, X.RDX: arg})
    require(rax == out, "read returns its output")
    check_reads(env)
    tag = mem.read(out, 8)
    if tag == 5:
        word = mem.read(out + 8, 8)
        payload = "-" if word == 0 else "o%d" % env.objects.index(word) if word in env.objects else "x%x" % word
    else:
        words = tuple(mem.read(out + 8 + 8 * i, 8) for i in range(3))
        payload = "s" if words == env.calls[0].get("string") else "x" + mem.bytes_at(out + 8, 24).hex()
    return "read %s h%d | %d %s" % (row[0], hash_index, tag, payload), (tag, payload[0])


def trace(env):
    return " ".join(env.trace) or "-"


def signed(value):
    return (value + (1 << 63)) % (1 << 64) - (1 << 63)


def counts(env):
    """Strong-count changes of the default static and of each decoded object over one run."""
    objects = ",".join("%d" % signed(env.memory.read(obj, 8) - OBJECT_COUNT) for obj in env.objects)
    return "%d %s" % (signed(env.memory.read(env.default, 8) - DEFAULT_COUNT), objects)


def run_fold(env, row, hash_index, once):
    hash_bytes = HASHES[hash_index]
    env.reset([row], hash_bytes, once)
    mem = env.memory
    arg = env.arena.alloc(0x20)
    mem.put_bytes(arg, hash_bytes)
    rax = env.m.run(ADAPTER, {X.RDI: env.db, X.RSI: arg})
    check_reads(env)
    return "fold %s h%d %d | %s %s | %s" % (row[0], hash_index, once, pointer_token(env, rax), counts(env), trace(env))


def run_prep(env, fn, row, hash_index, once, present=False):
    """One preparation over an account image; `row` is offered to a code read, which the code may not make."""
    hash_bytes = KECCAK_EMPTY if hash_index is None else HASHES[hash_index]
    env.reset([row], hash_bytes, once)
    mem = env.memory
    account, host = env.arena.alloc(0xA8), env.arena.alloc(0x10)
    mem.put_bytes(account, bytes((0x30 + i) & 0xFF for i in range(0xA8)))
    mem.put_bytes(account + 0x48, hash_bytes)
    old = env.objects[2] if present else 0
    mem.write(account + 0x70, 8, old)
    mem.write(host, 8, env.db)
    before = mem.bytes_at(account, 0xA8)
    env.m.run(fn, {X.RDI: account, X.RSI: host})
    check_reads(env)
    after = mem.bytes_at(account, 0xA8)
    changed = [i for i in range(0xA8) if before[i] != after[i] and not 0x70 <= i < 0x78]
    require(not changed, "prep writes only the code field: %s" % changed)
    code = pointer_token(env, mem.read(account + 0x70, 8))
    return "prep %x %s %s %d %s | %s %s | %s" % (fn, row[0], "e" if hash_index is None else "h%d" % hash_index, once,
                                                 pointer_token(env, old) if old else "-", code, counts(env),
                                                 trace(env))


def run_all(env):
    rows = outcomes()
    lines, tags = [], {}
    for i, row in enumerate(rows):
        line, seen = run_read(env, row, i % len(HASHES))
        lines.append(line)
        tags[seen] = tags.get(seen, 0) + 1
        env.finish()
    for once in ONCE:
        for i, row in enumerate(rows):
            lines.append(run_fold(env, row, i % len(HASHES), once))
            env.finish()
    found = next(row for row in rows if row[1][0] == "P" and row[1][3][0] == "V" and row[1][3][2] is not None)
    for fn in PREPS:
        for once in ONCE:
            for i, row in enumerate(rows):
                lines.append(run_prep(env, fn, row, i % len(HASHES), once))
                env.finish()
            lines.append(run_prep(env, fn, found, None, once))
            env.finish()
        # present code with the empty hash and with every other hash (review finding: evidence)
        for once in ONCE:
            for hash_index in (None,) + tuple(range(len(HASHES))):
                lines.append(run_prep(env, fn, found, hash_index, once, present=True))
                env.finish()
    return rows, lines, tags


def build(patches=None, image=None):
    env = Env(image or X.load_image(), patches)
    rows, lines, tags = run_all(env)
    head = ["# node #115 code read 0x3d48830 with decoder 0x3d484f0, alone (read), under the adapter 0x43c8ec0 "
            "(fold) and under the code-object preparations 0x433c5d0 / 0x433c700 (prep)",
            "# generated by research/work-items/RE-011-node115-code-read-tags/emulate.py from node #115",
            "# %s; executed #115 code, stubbed leaf callees" % X.SHA256,
            "# script: E<w0> backend error, N<w1> absent, P<w1>:<length>/V<codec word>.<i|z> decoded object i "
            "(z: null), P<w1>:<length>/X<codec word>.<string cap>.<payload cap> decode error",
            "# read <script> h<i> | <tag> <-|o<i>|s> ; fold <script> h<i> <once> | <D|F<i>> <counts> | <trace> ; "
            "prep <fn> <script offered> <e|h<i>> <once> <code field before: -|F<i>> | <code field> <counts> | <trace>",
            "# D: the default code static 0x64fdfc0; once: its state dword (nonzero runs the initializer 0x435059c); "
            "trace: C code read, fe error string freed, init initializer, - none; e: the hash keccak256(\"\"); "
            "h<i>: hash i, the key the code read must receive",
            "# counts: <default strong-count delta> <delta of object 0>,<object 1>,<object 2> (decoded objects F<i>, "
            "each holding one reference, the codec's, before the run)"]
    head += ["hash %d %s" % (i, h.hex()) for i, h in enumerate(HASHES)]
    text = "\n".join(head + lines) + "\n"
    stats = {"reads": len(rows), "lines": len(lines), "tags": {"%d %s" % k: v for k, v in sorted(tags.items())},
             "steps": env.m.steps, "coverage": coverage(env)}
    return {FILE: text}, stats


def coverage(env):
    import capstone
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    out = {}
    for va in REAL:
        start, end = env.image.exact_fde(va)
        rows = [r.address for r in decoder.disasm(env.image.blob[env.image.offset(start):env.image.offset(end)], start)]
        missing = sorted(set(rows) - env.m.seen)
        out["%#x" % va] = ("%d/%d" % (len(rows) - len(missing), len(rows)), ["%#x" % a for a in missing])
    return out


# Code-byte controls: each patch must change the vectors or fail a generator check.
CONTROLS = [
    ("read: found writes tag 6 (0x3d488ec)", 0x3D488EF, "05000000", "06000000"),
    ("read: backend error writes tag 4 (0x3d488fa)", 0x3D488FD, "03000000", "04000000"),
    ("read: absent writes tag 0 (0x3d48913)", 0x3D48916, "05000000", "00000000"),
    ("read: absent writes pointer word 1 (0x3d4890b)", 0x3D4890F, "00000000", "01000000"),
    ("read: decoder result test compares with 4 (0x3d488dd)", 0x3D488E0, "05", "04"),
    ("decoder: success writes tag 3 (0x3d4854b)", 0x3D4854C, "05000000", "03000000"),
    ("decoder: error writes tag 3 (0x3d4862d)", 0x3D4862E, "04000000", "03000000"),
    ("decoder: success object read from +0x10 (0x3d48542)", 0x3D48542, "488b442468", "488b442470"),
    ("adapter: tag test compares with 3 (0x43c8ef1)", 0x43C8EF4, "05", "03"),
    ("adapter: null test inverted (0x43c8eff)", 0x43C8EFF, "75", "74"),
    ("adapter: error arm skips the message free (0x43c8f06)", 0x43C8F06, "72", "73"),
    ("prep 0x433c5d0: null test inverted (0x433c661)", 0x433C661, "75", "74"),
    ("prep 0x433c700: empty-hash test inverted (0x433c74c)", 0x433C74C, "74", "75"),
    ("prep 0x433c700: tag test compares with 4 (0x433c783)", 0x433C786, "05", "04"),
    # review finding (bytes): the hash halves are combined by pand; each half alone must change the vectors
    ("prep 0x433c5d0: only hash bytes 16..32 decide (pand -> movdqa xmm0, xmm1 at 0x433c60f)", 0x433C60F,
     "660fdbc1", "660f6fc1"),
    ("prep 0x433c700: only hash bytes 16..32 decide (pand -> movdqa xmm0, xmm1 at 0x433c73f)", 0x433C73F,
     "660fdbc1", "660f6fc1"),
    ("prep 0x433c5d0: only hash bytes 0..16 decide (pand xmm0, xmm0 at 0x433c60f)", 0x433C60F, "660fdbc1", "660fdbc0"),
    ("prep 0x433c700: only hash bytes 0..16 decide (pand xmm0, xmm0 at 0x433c73f)", 0x433C73F, "660fdbc1", "660fdbc0"),
    # review finding (evidence): a reference taken on found code must reach the crate
    ("adapter: found code gains a reference (jne 0x43c8f3e -> 0x43c8f38, lock inc, at 0x43c8eff)", 0x43C8EFF,
     "753d", "7537"),
    ("prep 0x433c5d0: found code gains a reference (jne 0x433c6ab -> 0x433c6a5, lock inc, at 0x433c661)", 0x433C661,
     "7548", "7542"),
]


def patched(image, label, va, old, new):
    old_b, new_b = bytes.fromhex(old), bytes.fromhex(new)
    require(image.blob[image.offset(va):image.offset(va) + len(old_b)] == old_b, "control anchor " + label)
    require(len(old_b) == len(new_b) and old_b != new_b, "control changes bytes in place " + label)
    return {va + i: b for i, b in enumerate(new_b)}


def build_control(image, control):
    """Vectors of the patched code, or the generator check that rejected it."""
    try:
        return build(patched(image, *control), image)[0], None
    except (Fail, B.Fail, X.Halt, X.EvidenceError, X.Panicked) as error:
        return None, "%s: %s" % (type(error).__name__, error)


def run_controls():
    image = X.load_image()
    base = build(None, image)[0]
    results = []
    for control in CONTROLS:
        texts, error = build_control(image, control)
        changed = [error] if error else sorted(name for name in texts if texts[name] != base[name])
        require(changed, "code-byte control survived: " + control[0])
        results.append((control[0], changed, texts))
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--check", action="store_true", help="compare with the committed vectors and run the controls")
    parser.add_argument("--controls-to", help="write each control's vectors under this directory")
    args = parser.parse_args()
    texts, stats = build()
    if args.check or args.controls_to:
        if args.check:
            for name, text in texts.items():
                require((TESTS / name).read_text() == text, name + " equals the regenerated emulation")
        for n, (label, changed, control_texts) in enumerate(run_controls()):
            print("control:", label, "->", ", ".join(changed))
            if args.controls_to and control_texts:
                out = Path(args.controls_to) / ("control-%02d" % n)
                out.mkdir(parents=True, exist_ok=True)
                for name, text in control_texts.items():
                    (out / name).write_text(text)
        stats["controls"] = len(CONTROLS)
    else:
        for name, text in texts.items():
            (TESTS / name).write_text(text)
    for name, text in texts.items():
        stats[name] = {"lines": text.count("\n"), "sha256": hashlib.sha256(text.encode()).hexdigest()}
    for key in sorted(stats):
        print(key, stats[key])


if __name__ == "__main__":
    try:
        main()
    except (Fail, B.Fail) as error:
        print("emulate: " + str(error), file=sys.stderr)
        sys.exit(1)
