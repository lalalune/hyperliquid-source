#!/usr/bin/env python3
"""Execute the node #115 state reads 0x3d48970 (account) and 0x3d48700
(storage) with their decoders 0x3d48330 and 0x3d48180, alone and under the
folding reads 0x43c8f80 and 0x43c89a0, and write exact vectors for
`src/node115-sstore-journaled` (tests/emulated-state-reads.txt).

Real #115 code (interpreted from the authenticated ELF by tools/x86_115.py,
never run natively): the two reads, the two decoders and the two folding
reads. Stubbed leaf callees, every argument checked: the key builders
0x3d48020 and 0x3d47d20, the key view 0x3d9e820, the backend get 0x3d5e960,
the value bytes 0x5d35050 and release 0x5d35010 of a returned handle (GOT
0x64e61b0, 0x64e61b8), the codecs 0x3262b90 and 0x3151e90, the hex encoder
0x4303530, the formatter 0x141e3a0 (GOT 0x64df6e8), the error-kind drop
0x3d57fc0 and the deallocator 0x635de30 (GOT 0x64df4a0). The scripted leaf
results include words outside each leaf's own domain: backend first words
other than i64::MIN, absent-value words with high bits set, codec tag words
with high bits set, and every error-kind byte 0..=7 and 0xff.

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
TESTS = ROOT / "src/node115-sstore-journaled/tests"
FILE = "emulated-state-reads.txt"
FILES = (FILE,)

ACCOUNT_READ, STORAGE_READ = 0x3D48970, 0x3D48700
ACCOUNT_DECODE, STORAGE_DECODE = 0x3D48330, 0x3D48180
BASIC, FOLD = 0x43C8F80, 0x43C89A0
REAL = (ACCOUNT_READ, STORAGE_READ, ACCOUNT_DECODE, STORAGE_DECODE, BASIC, FOLD)
KEY = {"A": 0x3D48020, "S": 0x3D47D20}
CODEC = {"A": 0x3262B90, "S": 0x3151E90}
RECEIVER = {"A": 0x20, "S": 0x1230}          # reader offsets in the state database
VIEW, BACKEND, HEX, KIND_DROP = 0x3D9E820, 0x3D5E960, 0x4303530, 0x3D57FC0
DEALLOC, VALUE_BYTES, RELEASE, FORMAT, ABORT = 0x635DE30, 0x5D35050, 0x5D35010, 0x141E3A0, 0x1680CAB
DISPLAY_ERROR, DISPLAY_STRING, TEMPLATE = 0x5C3EE30, 0x3D39FD0, 0x4304A5
GOT = {0x64DF4A0: DEALLOC, 0x64E61B0: VALUE_BYTES, 0x64E61B8: RELEASE, 0x64DF6E8: FORMAT, 0x64DF4C0: ABORT,
       0x64E0A40: DISPLAY_ERROR}
NICHE = 1 << 63
HANDLE = {"A": 0x7E0000A00, "S": 0x7E0000B00}   # backend object: reader +0x18 -> +0x40
# scripted leaf results
BACKEND_ERRORS = (0, 0x18, 0x7FFFFFFFFFFFFFFF, NICHE + 1, (1 << 64) - 1)   # first word (string capacity)
ABSENT = (0, 2, 0xFFFFFFFF, 1 << 32, 2 << 32 | 2)                          # second word, low dword != 1
PRESENT = (1, 0xFFFFFFFF << 32 | 1, 1 << 32 | 1)                           # second word, low dword == 1
CODEC_OK = (0, 2, 0xFFFFFFFF << 32, 0x7FFFFFFFFFFFFFFE)                    # codec tag word, low dword != 1
CODEC_ERR = (1, 0xA5A5A5A5 << 32 | 1)                                      # codec tag word, low dword == 1
KINDS = (0, 1, 2, 3, 4, 5, 6, 7, 0xFF)                                     # codec error-kind byte
LENGTHS = (0, 0x21, 0x48, 0x100)                                           # value byte lengths


class Fail(Exception):
    pass


def require(condition, label):
    if not condition:
        raise Fail(label)


def make_pools():
    return {
        "infos": [(0, bytes.fromhex(B.KECCAK_HEX), 0), ((1 << 256) - 1, bytes(range(32)), (1 << 64) - 1),
                  (1 << 200 | 0x1234, b"\x11" * 32, 7)],
        "words": [0, 1, (1 << 256) - 1, 0xDEADBEEF << 128 | 5],
        "addresses": [b"\x5a" * 20, bytes(19) + b"\x01", bytes(range(1, 21))],
        "keys": [bytes(32), b"\xff" * 32, bytes(range(32))],
    }


def outcomes(kind, pools):
    """Every scripted result of one read, as (token, script)."""
    rows = [("E%x" % w0, ("E", w0)) for w0 in BACKEND_ERRORS]
    rows += [("N%x" % w1, ("N", w1)) for w1 in ABSENT]
    n = len(pools["infos" if kind == "A" else "words"])
    i = 0
    for w1 in PRESENT:
        for t in CODEC_OK:
            length = LENGTHS[i % 4]
            rows.append(("P%x:%x/V%x.%d" % (w1, length, t, i % n), ("P", w1, length, ("V", t, i % n))))
            i += 1
        for t in CODEC_ERR:
            for k in KINDS:
                length = LENGTHS[i % 4]
                capf = 0x40 if i % 2 else 0
                kcap = (0x30 if i % 3 else 0) if k in (5, 6) else 0
                rows.append(("P%x:%x/X%x.%d.%x.%x" % (w1, length, t, k, capf, kcap),
                             ("P", w1, length, ("X", t, k, capf, kcap))))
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
        self.m.calls = {KEY["A"]: lambda m: self.key(m, "A"), KEY["S"]: lambda m: self.key(m, "S"),
                        CODEC["A"]: lambda m: self.codec(m, "A"), CODEC["S"]: lambda m: self.codec(m, "S"),
                        VIEW: self.view, BACKEND: self.backend, HEX: self.hex, KIND_DROP: self.kind_drop}
        self.m.slots = {DEALLOC: self.dealloc, VALUE_BYTES: self.value_bytes, RELEASE: self.release,
                        FORMAT: self.format, ABORT: self.forbidden}
        self.used = X.HEAP_SIZE
        self.serial = 0
        self.pools = make_pools()

    def reset(self, scripts, address, key):
        self.memory.reset(min(X.HEAP_SIZE, self.used + 0x100))
        self.arena = B.Arena(self.memory)
        self.scripts = {kind: list(rows) for kind, rows in scripts.items()}
        self.address, self.key_bytes = address, key
        self.calls, self.trace, self.errors = [], [], {}
        self.inv = None
        self.db = self.arena.alloc(0x1300)
        for kind, offset in RECEIVER.items():
            inner = self.arena.alloc(0x50)
            self.memory.write(self.db + offset + 0x18, 8, inner)
            self.memory.write(inner + 0x40, 8, HANDLE[kind])

    def finish(self):
        self.used = self.arena.top - X.HEAP_BASE

    # stubs -----------------------------------------------------------------
    def forbidden(self, m):
        raise X.Halt("forbidden callee reached")

    def key(self, m, kind):
        out, receiver, arg = m.regs[X.RDI], m.regs[X.RSI], m.regs[X.RDX]
        mem = m.memory
        require(receiver == self.db + RECEIVER[kind], kind + " key receiver")
        if kind == "A":
            require(mem.bytes_at(arg, 20) == self.address, "account key: the address")
        else:
            require(mem.bytes_at(arg, 32) == self.key_bytes and mem.bytes_at(arg + 32, 20) == self.address,
                    "storage key: slot key then address")
        require(self.scripts.get(kind), "unscripted %s read" % kind)
        token, script = self.scripts[kind].pop(0)
        self.serial += 1
        cap = 0x40 if self.serial % 3 else 0
        ptr = self.arena.alloc(0x40)
        for i, word in enumerate((cap, ptr, 20 if kind == "A" else 52)):
            mem.write(out + 8 * i, 8, word)
        self.inv = {"kind": kind, "token": token, "script": script, "events": [], "vec": out,
                    "owned": {"key": (ptr, cap)}}
        self.calls.append(self.inv)
        self.trace.append(kind)

    def view(self, m):
        out, src, flag = m.regs[X.RDI], m.regs[X.RSI], m.regs[X.RDX] & 0xFFFFFFFF
        inv, mem = self.inv, m.memory
        require(src == inv["vec"] and flag == 2, "key view arguments")
        require([mem.read(src + 0x18 + 8 * i, 8) for i in range(3)] == [0, 1, 0], "empty vector after the key")
        for i, word in enumerate((0x5649455700000000 | ord(inv["kind"]), inv["owned"]["key"][0], 20)):
            mem.write(out + 8 * i, 8, word)
        inv["view"] = out
        inv["events"].append("view")

    def backend(self, m):
        out, handle, view = m.regs[X.RDI], m.regs[X.RSI], m.regs[X.RDX]
        inv = self.inv
        require(handle == HANDLE[inv["kind"]] and view == inv["view"], "backend arguments")
        script = inv["script"]
        if script[0] == "E":
            ptr = self.arena.alloc(0x40)
            words = (script[1], ptr, 0x11)
            self.errors[ptr] = script[1]
            inv["string"] = words
        elif script[0] == "N":
            words = (NICHE, script[1], 0x7E0000C00)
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

    def codec(self, m, kind):
        out, reader, flag = m.regs[X.RDI], m.regs[X.RSI], m.regs[X.RDX] & 0xFFFFFFFF
        inv, mem = self.inv, m.memory
        require(inv["kind"] == kind and flag == (0 if kind == "A" else 1), "codec flag")
        data, length = inv["slice"]
        require([mem.read(reader + 8 * i, 8) for i in range(4)] == [data, length, data, length], "codec reader slice")
        require((mem.read(reader + 0x20, 1), mem.read(reader + 0x22, 2), mem.read(reader + 0x24, 1)) == (1, 0x20, 0),
                "codec reader flags")
        result = inv["script"][3]
        mem.write(out, 8, result[1])
        if result[0] == "V":
            if kind == "A":
                balance, code_hash, nonce = self.pools["infos"][result[2]]
                mem.put_bytes(out + 8, B.word_bytes(balance))
                mem.put_bytes(out + 0x28, code_hash)
                mem.write(out + 0x48, 8, nonce)
            else:
                mem.put_bytes(out + 8, B.word_bytes(self.pools["words"][result[2]]))
        else:
            _, _, k, _, kcap = result
            mem.put_bytes(out + 8, bytes([k]) + b"\x5e" * 7)
            ptr = self.arena.alloc(0x40)
            payload = (kcap, ptr, 0x13) if k in (5, 6) else (ptr, 0x7E0000D00 | k, 0x13)
            for i, word in enumerate(payload):
                mem.write(out + 0x10 + 8 * i, 8, word)
            inv["payload"] = payload
            if k in (5, 6):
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
        require(mem.read(mem.read(args, 8), 1) == result[2], "first argument: the codec error (kind byte)")
        require((mem.read(args + 8, 8), mem.read(args + 0x10, 8), mem.read(args + 0x18, 8))
                == (DISPLAY_ERROR, inv["hex"], DISPLAY_STRING), "format arguments")
        capf = result[3]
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
        for name, (owned, cap) in self.inv["owned"].items():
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
        events += ["hex", "format"] + (["free-hex"] if script[2] else [])
        if result[2] in (0, 1):
            events.append("kind-drop")
        elif result[2] in (5, 6) and result[4]:
            events.append("free-payload")
    return events + ["release"]


def check_reads(env):
    for inv in env.calls:
        require(inv["events"] == expected_events(inv), "%s read %s: leaf calls %s" % (inv["kind"], inv["token"],
                                                                                      inv["events"]))


def token(pool, value, raw):
    return "%d" % pool.index(value) if value in pool else "x" + raw.hex()


def info_at(mem, at):
    return (int.from_bytes(mem.bytes_at(at, 32), "little"), mem.bytes_at(at + 0x20, 32), mem.read(at + 0x40, 8))


def run_read(env, kind, row, address, key):
    env.reset({kind: [row]}, address, key)
    mem = env.memory
    out = env.arena.alloc(0x60)
    arg = env.arena.alloc(0x40)
    if kind == "A":
        mem.put_bytes(arg, address)
        rax = env.m.run(ACCOUNT_READ, {X.RDI: out, X.RSI: env.db + RECEIVER["A"], X.RDX: arg})
    else:
        mem.put_bytes(arg, key + address)
        rax = env.m.run(STORAGE_READ, {X.RDI: out, X.RSI: env.db + RECEIVER["S"], X.RDX: arg})
    require(rax == out, "read returns its output")
    check_reads(env)
    tag, sub, payload = mem.read(out, 8), "-", "-"
    if tag == 1 and kind == "A":
        payload = token(env.pools["infos"], info_at(mem, out + 8), mem.bytes_at(out + 8, 0x48))
    elif tag == 1:
        payload = token(env.pools["words"], int.from_bytes(mem.bytes_at(out + 8, 32), "little"),
                        mem.bytes_at(out + 8, 32))
    elif tag == 2:
        sub = "%d" % mem.read(out + 8, 8)
        words = tuple(mem.read(out + 0x10 + 8 * i, 8) for i in range(3))
        payload = "s" if words == env.calls[0].get("string") else "x" + mem.bytes_at(out + 0x10, 24).hex()
    return "read %s %s | %d %s %s" % (kind, row[0], tag, sub, payload), (kind, tag, sub)


def run_basic(env, row, address):
    env.reset({"A": [row]}, address, None)
    mem = env.memory
    out, arg = env.arena.alloc(0x60), env.arena.alloc(0x20)
    mem.put_bytes(arg, address)
    rax = env.m.run(BASIC, {X.RDI: out, X.RSI: env.db, X.RDX: arg})
    require(rax == out, "basic read returns its output")
    check_reads(env)
    tag = mem.read(out, 8)
    require(tag in (0, 1), "Option tag")
    result = "none"
    if tag:
        require(mem.read(out + 0x50, 8) == 0 and mem.read(out + 0x58, 4) == 0, "zeroed code fields")
        result = "F" + token(env.pools["infos"], info_at(mem, out + 8), mem.bytes_at(out + 8, 0x48))
    return "basic %s | %s | %s" % (row[0], result, " ".join(env.trace))


def run_fold(env, arow, srow, address, key):
    env.reset({"A": [arow], "S": [srow]}, address, key)
    mem = env.memory
    out, arg, key_at = env.arena.alloc(0x20), env.arena.alloc(0x20), env.arena.alloc(0x20)
    mem.put_bytes(arg, address)
    mem.put_bytes(key_at, key)
    rax = env.m.run(FOLD, {X.RDI: out, X.RSI: env.db, X.RDX: arg, X.RCX: key_at})
    require(rax == out, "storage read returns its output")
    check_reads(env)
    value = token(env.pools["words"], int.from_bytes(mem.bytes_at(out, 32), "little"), mem.bytes_at(out, 32))
    return "fold %s %s | %s | %s" % (arow[0], srow[0], value, " ".join(env.trace))


def run_all(env):
    """Every read alone, every account script under 0x43c8f80, and under 0x43c89a0 every storage script
    after a decoded account (one storage script, round robin, after any other account script)."""
    pools = env.pools
    rows = {kind: outcomes(kind, pools) for kind in "AS"}
    lines, tags = [], {}
    for kind in "AS":
        for i, row in enumerate(rows[kind]):
            line, seen = run_read(env, kind, row, pools["addresses"][i % 3], pools["keys"][i // 3 % 3])
            lines.append(line)
            tags[seen] = tags.get(seen, 0) + 1
            env.finish()
    for i, row in enumerate(rows["A"]):
        lines.append(run_basic(env, row, pools["addresses"][i % 3]))
        env.finish()
    folds = 0
    for i, arow in enumerate(rows["A"]):
        found = arow[1][0] == "P" and arow[1][3][0] == "V"
        for srow in rows["S"] if found else [rows["S"][i % len(rows["S"])]]:
            lines.append(run_fold(env, arow, srow, pools["addresses"][folds % 3], pools["keys"][folds // 3 % 3]))
            folds += 1
            env.finish()
    return rows, lines, tags, folds


def build(patches=None, image=None):
    env = Env(image or X.load_image(), patches)
    pools = env.pools
    rows, lines, tags, folds = run_all(env)
    head = ["# node #115 state reads 0x3d48970 (A) and 0x3d48700 (S) with decoders 0x3d48330 and 0x3d48180, "
            "alone (read) and under 0x43c8f80 (basic) and 0x43c89a0 (fold)",
            "# generated by research/work-items/RE-011-node115-state-read-tags/emulate.py from node #115",
            "# %s; executed #115 code, stubbed leaf callees" % X.SHA256,
            "# script: E<w0> backend error, N<w1> absent, P<w1>:<length>/V<codec tag>.<i> decoded value i, "
            "P<w1>:<length>/X<codec tag>.<kind>.<string cap>.<payload cap> decode error",
            "# read <A|S> <script> | <tag> <sub-tag|-> <value index|s|-> ; basic <script> | none|F<i> | <trace> ; "
            "fold <account> <storage> | <word index> | <trace>; trace: reads in order, fe = error string freed"]
    head += ["info %d %064x %s %d" % (i, b, h.hex(), n) for i, (b, h, n) in enumerate(pools["infos"])]
    head += ["word %d %064x" % (i, w) for i, w in enumerate(pools["words"])]
    text = "\n".join(head + lines) + "\n"
    stats = {"reads": len(rows["A"]) + len(rows["S"]), "basic": len(rows["A"]), "fold": folds,
             "tags": {"%s %d %s" % k: v for k, v in sorted(tags.items())}, "steps": env.m.steps,
             "coverage": coverage(env)}
    return {FILE: text}, stats


def coverage(env):
    import capstone
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    out = {}
    for va in REAL:
        start, end = env.image.exact_fde(va)
        rows = [r.address for r in decoder.disasm(env.image.blob[env.image.offset(start):env.image.offset(end)], start)]
        out["%#x" % va] = "%d/%d" % (len(env.m.seen.intersection(rows)), len(rows))
    return out


# Code-byte controls: each patch must change the vectors or fail a generator check.
CONTROLS = [
    ("account absent writes tag 3 (0x3d48a69)", 0x3D48A6C, "00000000", "03000000"),
    ("account backend error writes tag 3 (0x3d48a60)", 0x3D48A63, "02000000", "03000000"),
    ("account backend error sub-tag 1 (0x3d48a50)", 0x3D48A54, "03000000", "01000000"),
    ("account decode error writes tag 3 (0x3d48a44)", 0x3D48A45, "02000000", "03000000"),
    ("account found writes tag 3 (0x3d48a98)", 0x3D48A99, "01000000", "03000000"),
    ("account read takes decoder tag 0 as the error (0x3d48a2f)", 0x3D48A33, "01", "00"),
    ("account decoder error returns tag 0 (0x3d48499)", 0x3D4849A, "01000000", "00000000"),
    ("account decoder error sub-tag 1 (0x3d48491)", 0x3D48495, "04000000", "01000000"),
    ("storage absent writes tag 3 (0x3d487f2)", 0x3D487F5, "00000000", "03000000"),
    ("storage backend error sub-tag 1 (0x3d487d9)", 0x3D487DD, "03000000", "01000000"),
    ("storage tag increment removed (0x3d487c3)", 0x3D487C3, "48ffc0", "0f1f00"),
    ("storage decoder error returns tag 2 (0x3d482d5)", 0x3D482D6, "01000000", "02000000"),
    ("basic read keeps only low dword 3 (0x43c902d)", 0x43C902F, "01", "03"),
    ("fold tests storage tag bit 1 (0x43c8ab3)", 0x43C8AB4, "01", "02"),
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
        results.append((control[0], changed))
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--check", action="store_true", help="compare with the committed vectors and run the controls")
    args = parser.parse_args()
    texts, stats = build()
    if args.check:
        for name, text in texts.items():
            require((TESTS / name).read_text() == text, name + " equals the regenerated emulation")
        for label, changed in run_controls():
            print("control rejected:", label, "->", ", ".join(changed))
        stats["controls_rejected"] = len(CONTROLS)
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
