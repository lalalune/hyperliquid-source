#!/usr/bin/env python3
"""RE-010 #3925 #115: which ledger events the recording vault transfer body 0x5594f60 hands to 0x51fb310,
and what 0x51fb310 / 0x51ca4e0 keep of them.

Static reads plus interpretation of the real #115 bytes with tools/x86_115.py. The target is never executed.
`--write` regenerates records.json; the default mode recomputes everything and requires equality.
"""
import argparse
import hashlib
import json
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from x86_115 import (Halt, Machine, decode, load_image, MARK_BASE, POISON, STACK_TOP, HEAP_BASE,  # noqa: E402
                     RAX, RCX, RDX, RBX, RSP, RBP, RSI, RDI, R8, R9, R12, R13, R14, R15)

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TOP = (1 << 64) - 1
NICHE = 0x8000000000000000
NONE = NICHE + 0x19

BODY_A, BODY_44, BODY_B = 0x5594F60, 0x2C3F5E0, 0x55988F0
SINK, RECORDER, SERIALIZER = 0x51FB310, 0x51CA4E0, 0x53D2FF0
SLOT_RECORD, SLOT_DISCARD, SLOT_MOVE, SLOT_SPLIT, SLOT_LIST = 0x64EBC18, 0x64E6AD0, 0x64E7BB0, 0x64E7BD8, 0x64E6AD8
SLOT_ALLOC, SLOT_MEMCPY, SLOT_FREE, SLOT_CLOCK, SLOT_GROW = 0x64DF480, 0x64DF508, 0x64DF4A0, 0x64E0990, 0x64EBBD8
SLOT_REALLOC = 0x64DF588                             # finish_grow 0x43bd5cb: (old ptr, new size)
LOOKUP, HASH, ALLOC_KEY = 0x4DE3AD0, 0x421DC00, 0x543BF40
DROP_DELTA, DROP_RECORD, MODE0_WRITER, MODE2_WRITER = 0x51C1890, 0x51C15A0, 0x4E3C5A0, 0x4E3BE20
FIELD_HELPERS = {0x509A2B0: "tag", 0x506D150: "address", 0x507EFC0: "f64", 0x5079EE0: "u64", 0x5B2C010: "close"}
TABLE = 0x9237B4

# Frame and heap fixture addresses (controlled memory images, not captured node state).
FRAME = STACK_TOP - 0x1000
BASE = HEAP_BASE + 0x10000       # recording exchange state, 0x5000 bytes
VAULT_MAP, VAULT_OBJ, LIST0, PAYLOAD, USER_AT = (HEAP_BASE + 0x1000, HEAP_BASE + 0x2000, HEAP_BASE + 0x3000,
                                                 HEAP_BASE + 0x4000, HEAP_BASE + 0x5000)
BUMP0 = HEAP_BASE + 0x100000

USER = bytes(range(0x11, 0x25))                      # 20-byte depositor
VAULT = bytes(range(0x41, 0x55))                     # 20-byte vault address (lookup key)
LEADER = bytes(range(0x71, 0x85))                    # 20-byte leader address stored in the vault object +0xa0
TIME = bytes.fromhex("0123456789abcdef1a2b3c4d")     # 12-byte block time at state +0x60


def require(ok, message):
    if not ok:
        raise SystemExit("FAIL: " + message)


def h(value):
    return "%#x" % value


def f64(value):
    return struct.unpack("<Q", struct.pack("<d", value))[0]


def pattern(tag, count):
    out = b""
    seed = tag.encode()
    while len(out) < count:
        seed = hashlib.sha256(seed).digest()
        out += seed
    return out[:count]


# ---------------------------------------------------------------- static facts
def insns(image, start):
    import capstone
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    s, e = image.exact_fde(start)
    code = bytes(image.blob[image.offset(s):image.offset(e)])
    out = list(md.disasm(code, s))
    require(out and out[-1].address + out[-1].size == e, "linear decode of %#x reaches its FDE end" % s)
    return s, e, out


def slot_calls(image, start, slots):
    s, e, out = insns(image, start)
    sites = []
    for ins in out:
        if ins.bytes[:2] == b"\xff\x15":
            slot = ins.address + ins.size + struct.unpack_from("<i", ins.bytes, 2)[0]
            if slot in slots:
                sites.append([h(ins.address), h(slot)])
    return [h(s), h(e)], sites


def text_census(image, slots):
    text = image.named[".text"]
    blob, base, off = image.blob, text["address"], text["offset"]
    counts = {s: 0 for s in slots}
    at = blob.find(b"\xff\x15", off, off + text["size"])
    while at != -1:
        va = base + at - off
        slot = va + 6 + struct.unpack_from("<i", blob, at + 2)[0]
        if slot in counts:
            counts[slot] += 1
        at = blob.find(b"\xff\x15", at + 1, off + text["size"])
    return {h(s): n for s, n in counts.items()}


def import_name(image, slot):
    for sec in (".rela.dyn", ".rela.plt"):
        rows = image.named[sec]
        for at in range(rows["offset"], rows["offset"] + rows["size"], 24):
            off, info, _ = struct.unpack_from("<QQq", image.blob, at)
            if off == slot:
                dynsym, dynstr = image.named[".dynsym"], image.named[".dynstr"]
                name = struct.unpack_from("<I", image.blob, dynsym["offset"] + 24 * (info >> 32))[0]
                start = dynstr["offset"] + name
                return [sec, info & 0xFFFFFFFF, bytes(image.blob[start:image.blob.index(b"\0", start)]).decode()]
    return None


def statics(image):
    rel = image.relative()
    slots = {}
    for slot in (SLOT_RECORD, SLOT_DISCARD, SLOT_MOVE, SLOT_SPLIT, SLOT_LIST, SLOT_ALLOC, SLOT_FREE, SLOT_CLOCK,
                 SLOT_GROW):
        require(slot in rel, "RELATIVE slot %#x" % slot)
        slots[h(slot)] = h(rel[slot])
    imports = [import_name(image, slot) for slot in (SLOT_MEMCPY,)]
    require(imports[0] is not None and imports[0][2] == "memcpy" and SLOT_MEMCPY not in rel, "slot 0x64df508 imports memcpy")
    fdes = {h(x): h(image.exact_fde(x)[1]) for x in (BODY_A, BODY_44, BODY_B, SINK, RECORDER, SERIALIZER,
                                                    0x44AE810, 0x44AF2F0, LOOKUP, HASH, ALLOC_KEY)}
    sinks = {name: slot_calls(image, body, {SLOT_RECORD, SLOT_DISCARD, SLOT_MOVE, SLOT_SPLIT})
             for name, body in (("arm44", BODY_44), ("inner_a", BODY_A), ("inner_b", BODY_B))}
    require([x[0] for x in sinks["inner_a"][1]] == ["0x5595a4b", "0x5595fcc", "0x5596c18", "0x5596d37"],
            "inner A call order: move core, recording sink, split, recording sink")
    require([x[1] for x in sinks["inner_a"][1]] == [h(SLOT_MOVE), h(SLOT_RECORD), h(SLOT_SPLIT), h(SLOT_RECORD)],
            "inner A slots")
    for name in ("arm44", "inner_b"):
        require(sorted(x[1] for x in sinks[name][1]) == sorted([h(SLOT_MOVE), h(SLOT_SPLIT)] + [h(SLOT_DISCARD)] * 2),
                name + " calls the discarding sink twice")
    # The niche decode of the LedgerDelta serializer: index = word ^ 2^63 when the word is negative, else 0x15.
    _, _, ser = insns(image, SERIALIZER)
    seq = ser[5:15]
    require([i.mnemonic for i in seq] == ["mov", "movabs", "xor", "test", "mov", "cmovs", "lea", "movsxd", "add", "jmp"]
            and seq[0].op_str == "rax, qword ptr [rdi]" and seq[1].op_str == "rcx, 0x8000000000000000"
            and seq[4].op_str == "eax, 0x15"
            and seq[6].address + seq[6].size + struct.unpack_from("<i", seq[6].bytes, 3)[0] == TABLE,
            "serializer niche decode: index = word ^ 2^63 if the word is negative, else 0x15")
    table = [h(TABLE + struct.unpack_from("<i", image.blob, image.offset(TABLE + 4 * i))[0]) for i in range(25)]
    return {"fdes": fdes, "slots": slots, "memcpy_import": imports[0], "sink_calls": sinks,
            "text_ff15_census": text_census(image, (SLOT_RECORD, SLOT_DISCARD)), "serializer_table": table}


# ---------------------------------------------------------------- interpreter plumbing
class Stop(Exception):
    pass


class Rig:
    def __init__(self, image, real=(), patches=None):
        self.image = image
        self.m = Machine(image, patches)
        self.m.real = frozenset(real)
        self.m.memory.reset()
        self.m.memory.statics.clear()
        self.bump = BUMP0
        self.log = []
        self.tails = {}

    def hook_slot(self, slot, fn):
        self.m.memory.statics[slot] = MARK_BASE + slot
        self.m.slots[MARK_BASE + slot] = fn

    def real_slot(self, slot):
        self.m.memory.statics[slot] = self.image.relative()[slot]

    def alloc(self, size):
        at = self.bump
        self.bump += (size + 0x3F) & ~0x3F
        return at

    def put(self, addr, data):
        self.m.memory.put_bytes(addr, data)

    def q(self, addr, value):
        self.m.memory.write(addr, 8, value)

    def read(self, addr, count):
        return self.m.memory.bytes_at(addr, count)

    def word(self, addr):
        return self.m.memory.read(addr, 8)

    def drive(self, pc, stops, limit=40000):
        m = self.m
        while pc not in stops:
            limit -= 1
            if limit < 0:
                raise Halt("step limit")
            if pc in self.tails:
                self.tails[pc](m)
                pc = m.pop()
                continue
            row = m.cache.get(pc)
            if row is None:
                row = decode(m.read_code, pc)
                m.cache[pc] = row
            m.seen.add(pc)
            pc = m.step(row)
        return pc


def expect(ok, text):
    if not ok:
        raise Halt("stub check failed: " + text)


# ---------------------------------------------------------------- serializer (names the delta variants)
def serialize(image, word, patches=None):
    rig = Rig(image, real=[SERIALIZER], patches=patches)
    delta, writer, state, buf = rig.alloc(0xB0), rig.alloc(0x18), rig.alloc(8), rig.alloc(0x1000)
    rig.put(delta, struct.pack("<Q", word) + pattern("delta", 0xA8))
    rig.put(writer, struct.pack("<QQQ", 0x1000, buf, 0))
    rig.q(state, writer)
    out = []

    def field(kind):
        def hook(m):
            r = m.regs
            if kind == "close":
                out.append(["close", rig.read(r[RSI], r[RDX]).decode()])
            elif kind == "tag":
                out.append(["tag", rig.read(r[RSI], r[RDX]).decode(), rig.read(r[RCX], r[R8]).decode()])
            else:
                out.append([kind, rig.read(r[RSI], r[RDX]).decode(), r[RCX] - delta])
            r[RAX] = 0
        return hook
    for va, kind in FIELD_HELPERS.items():
        rig.m.calls[va] = field(kind)
    try:
        rig.m.run(SERIALIZER, {RDI: delta, RSI: state})
        status = "returned"
    except Halt as stop:
        status = "halted: " + str(stop)
    opened = rig.read(buf, 1) == b"{" and rig.word(writer + 0x10) == 1
    return {"word": h(word), "status": status, "opened": opened, "calls": out}


def variant_names(image):
    rows = []
    for index in range(25):
        if index == 0x15:
            continue
        row = serialize(image, NICHE + index)
        tag = [c for c in row["calls"] if c[0] == "tag"]
        row["index"] = index
        row["type"] = tag[0][2] if tag else None
        rows.append(row)
    return rows


# ---------------------------------------------------------------- 0x421dc00 (event context bytes), real bytes
def context_id(image, rsi, rdx, rcx, r8, patches=None):
    """Run the real 0x421dc00 with the call site's argument registers.

    RE-005-node115-event-context-id reads the arguments as rdi out, sil mode, rdx a, rcx b, r8 c. Mode and a
    select the branch: the arithmetic one calls nothing; the MessagePack (0x38d3100 -> 0x41d4eb0 -> Keccak
    0x5cda910/0x5cdad40) and ABI (0x44e6af0, 0x169e350) ones run their real callees here too. Every direct call
    and every slot whose R_X86_64_RELATIVE target lies in .text runs the real bytes; only the allocator slots
    (malloc 0x64df480, realloc 0x64df588, free 0x64df4a0) and memcpy are hooked. The overlay then writes len(a),
    a, len(b), b, len(c), c from byte 10.
    """
    m = Machine(image, patches)
    m.memory.reset()
    m.memory.statics.clear()
    text = image.named[".text"]
    lo, hi = text["address"], text["address"] + text["size"]

    class Text:
        def __contains__(self, va):
            return lo <= va < hi and va not in m.calls
    m.real = Text()
    for slot, target in image.relative().items():
        if lo <= target < hi:
            m.memory.statics[slot] = target
    heap, sizes = [HEAP_BASE + 0x200000], {}

    def bump(n):
        at = heap[0]
        heap[0] += (n + 0x3F) & ~0x3F
        sizes[at] = n
        return at

    def memcpy(mm):
        r = mm.regs
        mm.memory.copy(r[RDI], r[RSI], r[RDX])
        r[RAX] = r[RDI]

    def malloc(mm):
        mm.regs[RAX] = bump(mm.regs[RDI])

    def realloc(mm):
        r = mm.regs
        at = bump(r[RSI])
        mm.memory.copy(at, r[RDI], min(sizes.pop(r[RDI]), r[RSI]))
        r[RAX] = at

    def free(mm):
        sizes.pop(mm.regs[RDI])
    for slot, fn in ((SLOT_MEMCPY, memcpy), (SLOT_ALLOC, malloc), (SLOT_REALLOC, realloc), (SLOT_FREE, free)):
        m.memory.statics[slot] = MARK_BASE + slot
        m.slots[MARK_BASE + slot] = fn
    out = HEAP_BASE + 0x100
    m.memory.put_bytes(out, b"\x5a" * 32)
    m.run(HASH, {RDI: out, RSI: rsi, RDX: rdx, RCX: rcx, R8: r8})
    require(not sizes, "0x421dc00 frees every allocation it makes")
    if patches is None:
        SEEN["hash"].update(m.seen)
    return m.memory.bytes_at(out, 32)


CONTEXT_K = 0xF1357AEA2E62A9C5
CONTEXT_SEEDS = (0x89ABD75173154E28, 0xEA62407FF1EA5BB8, 0xB1825C50E63CE358, 0x78C3727A71762F98)


def re005_arithmetic_context(a, b, c):
    """RE-005-node115-event-context-id's reading of 0x421dc00 for the arithmetic branch (mode < 2, or mode 2
    with a > 0x19067a34): words rotl20((seed*K + c + s)*K) big-endian with s = (a*K + b)*K, then the overlay
    len||a, len||b from byte 10 and len||c only when it fits. Used only to cross-check the real bytes."""
    s = (((a * CONTEXT_K) + b) * CONTEXT_K) & TOP
    out = bytearray()
    for seed in CONTEXT_SEEDS:
        w = ((((seed * CONTEXT_K) + c + s) & TOP) * CONTEXT_K) & TOP
        out += (((w << 20) | (w >> 44)) & TOP).to_bytes(8, "big")
    zeros = [(64 - v.bit_length()) // 8 for v in (a, b, c)]

    def put(at, value, z):
        out[at] = 8 - z
        out[at + 1:at + 9 - z] = value.to_bytes(8, "big")[z:]
        return at + 9 - z
    at = put(put(10, a, zeros[0]), b, zeros[1])
    if zeros[0] + zeros[1] + 4 >= 9 - zeros[2]:
        put(at, c, zeros[2])
    return bytes(out)


def keccak256(data):
    """Keccak-256 (rate 136, delimiter 0x01), written from the Keccak reference description."""
    rc = [0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000, 0x000000000000808B,
          0x0000000080000001, 0x8000000080008081, 0x8000000000008009, 0x000000000000008A, 0x0000000000000088,
          0x0000000080008009, 0x000000008000000A, 0x000000008000808B, 0x800000000000008B, 0x8000000000008089,
          0x8000000000008003, 0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
          0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008]
    rot = [[0, 36, 3, 41, 18], [1, 44, 10, 45, 2], [62, 6, 43, 15, 61], [28, 55, 25, 21, 56], [27, 20, 39, 8, 14]]

    def rol(v, n):
        return ((v << n) | (v >> (64 - n))) & TOP if n else v

    def permute(a):
        for r in rc:
            c = [a[x][0] ^ a[x][1] ^ a[x][2] ^ a[x][3] ^ a[x][4] for x in range(5)]
            d = [c[(x - 1) % 5] ^ rol(c[(x + 1) % 5], 1) for x in range(5)]
            a = [[a[x][y] ^ d[x] for y in range(5)] for x in range(5)]
            b = [[0] * 5 for _ in range(5)]
            for x in range(5):
                for y in range(5):
                    b[y][(2 * x + 3 * y) % 5] = rol(a[x][y], rot[x][y])
            a = [[b[x][y] ^ (~b[(x + 1) % 5][y] & b[(x + 2) % 5][y]) for y in range(5)] for x in range(5)]
            a[0][0] ^= r
        return a
    pad = bytearray(data) + b"\x01"
    pad += b"\x00" * (-len(pad) % 136)
    pad[-1] |= 0x80
    state = [[0] * 5 for _ in range(5)]
    for at in range(0, len(pad), 136):
        for i in range(17):
            state[i % 5][i // 5] ^= int.from_bytes(pad[at + 8 * i:at + 8 * i + 8], "little")
        state = permute(state)
    return b"".join(state[i % 5][i // 5].to_bytes(8, "little") for i in range(4))


def msgpack_uint(v):
    if v < 0x80:
        return bytes([v])
    for limit, head, width in ((0x100, 0xCC, 1), (0x10000, 0xCD, 2), (1 << 32, 0xCE, 4)):
        if v < limit:
            return bytes([head]) + v.to_bytes(width, "big")
    return b"\xcf" + v.to_bytes(8, "big")


def re005_overlay(base, a, b, c):
    out = bytearray(base)
    zeros = [(64 - v.bit_length()) // 8 for v in (a, b, c)]

    def put(at, value, z):
        out[at] = 8 - z
        out[at + 1:at + 9 - z] = value.to_bytes(8, "big")[z:]
        return at + 9 - z
    at = put(put(10, a, zeros[0]), b, zeros[1])
    if zeros[0] + zeros[1] + 4 >= 9 - zeros[2]:
        put(at, c, zeros[2])
    return bytes(out)


def re005_branch(mode, a):
    """RE-005's branch rule for 0x421dc00 (0x421dc17, 0x421dcd2, 0x421de1b)."""
    if mode < 2:
        return "arithmetic"
    if mode == 2:
        return "arithmetic" if a > 0x19067A34 else "msgpack" if a >= 0xDF59BC0 else "abi"
    return "arithmetic" if a > 0x2A166DE8 else "abi" if a <= 0xD377BE0 else "msgpack"


def re005_msgpack_context(a, b, c):
    """RE-005's reading of the MessagePack branch: Keccak-256 of the array [a, b, c], then the overlay."""
    return re005_overlay(keccak256(b"\x93" + msgpack_uint(a) + msgpack_uint(b) + msgpack_uint(c)), a, b, c)


# ---------------------------------------------------------------- inner body A (recording vault transfer)
class InnerA:
    """Runs the real bytes of 0x5594f60 from a mid-body point with a synthesized frame; callees are hooked."""

    def __init__(self, image, patches=None, hash_mode=1, lookup_hit=True, word_28=None, mode=0x02):
        self.rig = rig = Rig(image, patches=patches)
        self.patches = patches
        self.sinks, self.calls = [], []
        # state, vault object, list element, payload copy and depositor bytes
        rig.put(BASE, pattern("state-head", 0x80))
        rig.q(BASE, hash_mode)                           # word tested by `cmp dword [r12], 1`
        if word_28 is not None:
            rig.q(BASE + 0x28, word_28)                  # a = [state+0x28], the branch selector with the mode
        rig.put(BASE + 0x60, TIME)
        rig.m.memory.write(BASE + 0x170A, 1, mode)       # mode byte at +0x170a (0xb9a + 0xb70)
        rig.put(VAULT_OBJ, pattern("vault-object", 0x100))
        rig.put(VAULT_OBJ + 0x8C, VAULT)
        rig.put(VAULT_OBJ + 0xA0, LEADER)
        rig.put(PAYLOAD + 8, VAULT)
        rig.put(USER_AT, USER)
        self.lookup_hit = lookup_hit
        rig.m.calls[LOOKUP] = self.on_lookup
        rig.m.calls[HASH] = self.on_hash
        rig.m.calls[ALLOC_KEY] = self.on_alloc_key
        rig.hook_slot(SLOT_LIST, self.on_list)
        rig.hook_slot(SLOT_ALLOC, self.on_alloc)
        rig.hook_slot(SLOT_MEMCPY, self.on_memcpy)
        rig.hook_slot(SLOT_RECORD, self.on_sink)
        rig.hook_slot(SLOT_MOVE, self.on_move)
        rig.hook_slot(SLOT_SPLIT, self.on_split)
        self.move_result = None
        self.split_result = None
        self.site = None

    # hooks ---------------------------------------------------------------
    def on_lookup(self, m):
        r = m.regs
        expect(r[RDI] == VAULT_MAP, "vault map argument")
        key = self.rig.read(r[RSI], 20)
        self.calls.append(["lookup", key.hex()])
        r[RAX] = VAULT_OBJ if self.lookup_hit else 0

    def on_list(self, m):
        r = m.regs
        expect(r[RDI] == BASE + 0x1330 and r[RSI] & 0xFFFFFFFF == 0, "list element 0 of base+0x1330")
        self.calls.append(["list", 0])
        r[RAX] = LIST0

    def on_hash(self, m):
        # SysV order: rdi out (frame offset), sil mode, rdx a, rcx b, r8 c. The 32 bytes come from the real
        # 0x421dc00 bytes run with these argument registers (context_id below), not from a stand-in pattern.
        r = m.regs
        self.calls.append(["hash", h(r[RDI] - FRAME), r[RSI] & 0xFF, h(r[RDX]), h(r[RCX]), r[R8]])
        self.rig.put(r[RDI], context_id(self.rig.image, r[RSI], r[RDX], r[RCX], r[R8], self.patches))

    def on_alloc(self, m):
        r = m.regs
        size = r[RDI]
        self.calls.append(["alloc", size])
        r[RAX] = self.rig.alloc(size)

    def on_alloc_key(self, m):
        r = m.regs
        self.calls.append(["alloc_key", r[RDI] & 0xFFFFFFFF, r[RSI] & 0xFFFFFFFF])
        r[RAX] = self.rig.alloc(r[RSI] & 0xFFFFFFFF)

    def on_memcpy(self, m):
        r = m.regs
        self.calls.append(["memcpy", r[RDX]])
        self.rig.m.memory.copy(r[RDI], r[RSI], r[RDX])
        r[RAX] = r[RDI]

    def on_sink(self, m):
        r = m.regs
        rig = self.rig
        cap, ptr, length = (rig.word(r[RSI] + 8 * i) for i in range(3))
        users = [rig.read(ptr + 20 * i, 20).hex() for i in range(length)]
        self.sinks.append({
            "site": h(self.site),
            "receiver": h(r[RDI] - BASE),
            "users": {"cap": cap, "len": length, "keys": users},
            "time": rig.read(r[RDX], 12).hex(),
            "hash": rig.read(r[RCX], 32).hex(),
            "delta": rig.read(r[R8], 0xB0).hex(),
        })

    def on_move(self, m):
        r = m.regs
        rig = self.rig
        ctx = rig.word(r[RSP])
        source = rig.read(r[RDX], 20)
        self.calls.append(["move_core", h(r[RDI] - FRAME), h(r[RSI]), source.hex(), h(r[RCX]), h(r[R8] - FRAME),
                           r[R9] & 0xFF, [h(rig.word(ctx + 8 * i)) for i in range(3)], rig.read(r[R8], 12).hex()])
        rig.put(r[RDI], self.move_result)

    def on_split(self, m):
        r = m.regs
        rig = self.rig
        ctx = r[R9]
        self.calls.append(["split", h(r[RDI] - FRAME), h(r[RSI]), rig.read(r[RDX], 20).hex(), h(r[RCX]),
                           h(m.xmm[0] & TOP), h(r[R8] - FRAME), [h(rig.word(ctx + 8 * i)) for i in range(3)]])
        rig.put(r[RDI], self.split_result)

    # runs ----------------------------------------------------------------
    def frame_common(self):
        rig = self.rig
        rig.put(FRAME, pattern("frame", 0x500))
        rig.q(FRAME + 0x20, BASE)
        rig.q(FRAME + 0xD0, VAULT_MAP)
        rig.q(FRAME + 0xD8, USER_AT)                      # pointer: depositor bytes 0..6
        rig.put(FRAME + 0xE0, USER[6:14])                 # depositor bytes 6..14
        rig.put(FRAME + 0xB8, USER[14:18] + b"\xee" * 4)  # depositor bytes 14..18 (high half ignored)
        rig.put(FRAME + 0x128, USER[18:20] + b"\xdd" * 6)  # depositor bytes 18..20 (rest ignored)

    def run(self, pc, regs, stops):
        m = self.rig.m
        m.regs = [POISON] * 16
        for reg, value in regs.items():
            m.regs[reg] = value
        m.regs[RSP] = FRAME
        m.xmm = [POISON | POISON << 64] * 16
        limit = 40000
        while pc not in stops:
            limit -= 1
            if limit < 0:
                raise Halt("step limit")
            if pc in (0x5595FCC, 0x5596D37):
                self.site = pc
            row = m.cache.get(pc)
            if row is None:
                row = decode(m.read_code, pc)
                m.cache[pc] = row
            m.seen.add(pc)
            pc = m.step(row)
        InnerA.seen |= m.seen
        return pc

    def deposit(self, result):
        """From 0x55958d7 (vault key staging before the lookup) through the deposit branch to the sink call."""
        rig = self.rig
        self.frame_common()
        rig.put(FRAME + 0x38, VAULT[6:14])
        rig.put(FRAME + 0xA8, VAULT[14:18] + b"\xcc" * 4)
        rig.q(FRAME + 0xB0, 0x2540BE400)                  # amount 10,000 USDC in 1e-6 units
        rig.put(FRAME + 0x120, b"\x01")                   # deposit flag bit 0
        rig.put(FRAME + 0x290, pattern("move-result-stack", 0xB0))
        self.move_result = result
        regs = {RBP: PAYLOAD + 8, R13: 0xBBBB0000 | int.from_bytes(VAULT[18:20], "little"), RBX: 0, R12: BASE}
        return self.run(0x55958D7, regs, {0x5595FD2, 0x5596539, 0x5596E22, 0x5595C05, 0x5596EC5})

    def withdraw(self, result):
        """From 0x5596b49 (second vault lookup) through the split call to both recording sink calls."""
        rig = self.rig
        self.frame_common()
        rig.put(FRAME + 0x27C, VAULT)
        rig.put(FRAME + 0x13C, VAULT)
        rig.q(FRAME + 0xC8, BASE + 0x1330)
        rig.q(FRAME + 0x120, BASE + 0x80)
        rig.q(FRAME + 0x270, BASE + 0x670)
        rig.q(FRAME + 0xA8, 0x12A05F200)                  # requested amount 5,000 USDC
        rig.q(FRAME + 0xC0, f64(0.25))
        rig.q(FRAME + 0x90, BASE + 0x60)
        rig.put(FRAME + 0x210, TIME)
        rig.put(FRAME + 0x290, pattern("split-result-stack", 0x168))
        self.split_result = result
        return self.run(0x5596B49, {}, {0x5595FD2, 0x5596E22, 0x5596FD4, 0x5596EC5})


def move_success():
    # vaults-move-core-115 rule 8: head 0x8000000000000004, f64 amount/1e6 at +8, vault address at +0x10.
    return struct.pack("<QQ", NICHE + 4, f64(10000.0)) + VAULT


def split_result(commission):
    head = struct.pack("<Q5Q", NICHE + 5, f64(5000.0), f64(commission), f64(12.5), f64(4000.0), f64(4987.5 - commission))
    body = head + VAULT + USER
    body += pattern("split-pad", 0xB0 - len(body))
    body += struct.pack("<q", 4987500000)                          # keep at +0xb0
    if commission > 0:
        body += struct.pack("<QQ", NICHE + 7, f64(commission)) + LEADER
    else:
        body += struct.pack("<Q", NONE) + pattern("no-leader", 0x1C)
    return body


SEEN = {"inner_a": set(), "sink": set(), "hash": set()}


def inner_a_cases(image, patches=None):
    rows = {}
    InnerA.seen = SEEN["inner_a"] if patches is None else set()
    for name, hash_mode in (("deposit", 1), ("deposit_zero_hash", 0)):
        a = InnerA(image, patches, hash_mode)
        end = a.deposit(move_success())
        rows[name] = {"end": h(end), "sinks": a.sinks, "calls": a.calls}
    a = InnerA(image, patches)
    end = a.deposit(struct.pack("<Q", NONE) + b"\x00" * 8 + struct.pack("<H", 0x2D))
    rows["deposit_err"] = {"end": h(end), "sinks": a.sinks, "calls": a.calls}
    for name, commission, hash_mode in (("withdraw_commission", 12.5, 1), ("withdraw_no_commission", 0.0, 0)):
        a = InnerA(image, patches, hash_mode)
        end = a.withdraw(split_result(commission))
        rows[name] = {"end": h(end), "sinks": a.sinks, "calls": a.calls}
    a = InnerA(image, patches)
    end = a.withdraw(struct.pack("<Q", NONE) + pattern("empty", 0x160))
    rows["withdraw_empty"] = {"end": h(end), "sinks": a.sinks, "calls": a.calls}
    # The gate compares the whole dword with 1; the mode byte only matters for some a (review finding 2).
    for name, hash_mode, word_28, mode in GATE_AND_MODE_CASES:
        a = InnerA(image, patches, hash_mode, word_28=word_28, mode=mode)
        end = a.deposit(move_success())
        rows[name] = {"end": h(end), "sinks": a.sinks, "calls": a.calls}
    return rows


# (name, state dword, [state+0x28] or None for the fixture's word, mode byte at +0x170a)
GATE_AND_MODE_CASES = (
    ("deposit_state_3", 3, None, 2),
    ("deposit_state_0x101", 0x101, None, 2),
    ("deposit_a_0x10000000_mode_0", 1, 0x10000000, 0),
    ("deposit_a_0x10000000_mode_2", 1, 0x10000000, 2),
    ("deposit_a_0x20000000_mode_2", 1, 0x20000000, 2),
    ("deposit_a_0x20000000_mode_3", 1, 0x20000000, 3),
)


def check_inner_a(rows):
    users2 = {"cap": 2, "len": 2, "keys": [USER.hex(), VAULT.hex()]}
    dep = rows["deposit"]
    require(dep["end"] == "0x5595fd2" and len(dep["sinks"]) == 1, "deposit reaches one recording sink call")
    s = dep["sinks"][0]
    require(s["site"] == "0x5595fcc" and s["receiver"] == "0x7c0" and s["users"] == users2, "deposit sink args")
    require(s["delta"] == (move_success() + pattern("move-result-stack", 0xB0)[0x24:]).hex(),
            "deposit delta is the move core's 0xb0-byte result, forwarded verbatim")
    require(s["time"] == TIME.hex(), "deposit time is state +0x60")
    move = [c for c in dep["calls"] if c[0] == "move_core"]
    require(len(move) == 1 and move[0][1:] == ["0x290", h(VAULT_OBJ), USER.hex(), h(0x2540BE400), "0x210", 0,
                                               [h(LIST0), h(BASE + 0x80), h(BASE + 0x670)], TIME.hex()],
            "move core: result buffer, vault object, depositor, amount, block time, r9b 0, context words")
    head = pattern("state-head", 0x80)
    word_28, word_08 = struct.unpack_from("<Q", head, 0x28)[0], struct.unpack_from("<Q", head, 8)[0]
    want_hash = [2, h(word_28), h(word_08), 0]                # sil, rdx, rcx, r8
    hashes = [c[1:] for c in dep["calls"] if c[0] == "hash"]
    require(hashes == [["0x150"] + want_hash],
            "state word 1: 0x421dc00(out rsp+0x150, mode=byte +0x170a, a=[+0x28] (rdx), b=[+8] (rcx), c=0)")
    # RE-005-node115-event-context-id overlay: byte 10 len(a), a big-endian, len(b), b, len(c)=0 for c=0.
    overlay = "08" + "%016x" % word_28 + "08" + "%016x" % word_08 + "00"
    require(s["hash"][20:58] == overlay and s["hash"] == re005_arithmetic_context(word_28, word_08, 0).hex(),
            "the real 0x421dc00 bytes overlay a=[+0x28] before b=[+8] and equal RE-005's arithmetic reading")
    require([c for c in dep["calls"] if c[0] == "lookup"][0][1] == VAULT.hex(), "lookup key is the vault")
    zero = rows["deposit_zero_hash"]["sinks"][0]
    require(zero["hash"] == "00" * 32 and not [c for c in rows["deposit_zero_hash"]["calls"] if c[0] == "hash"],
            "state word 0 skips the hash helper and passes 32 zero bytes")
    require(rows["deposit_err"]["sinks"] == [] and rows["deposit_err"]["end"] == "0x5596539", "move core Err records nothing")
    wc = rows["withdraw_commission"]
    require(wc["end"] == "0x5595fd2" and [x["site"] for x in wc["sinks"]] == ["0x5596d37", "0x5595fcc"],
            "withdrawal with commission records twice: leader event first, then the withdrawal")
    lead, main = wc["sinks"]
    result = split_result(12.5)
    split = [c for c in wc["calls"] if c[0] == "split"]
    require(len(split) == 1 and split[0][1:] == ["0x290", h(VAULT_OBJ), USER.hex(), h(0x12A05F200), h(f64(0.25)),
                                                 "0x210", [h(LIST0), h(BASE + 0x80), h(BASE + 0x670)]],
            "split call arguments")
    require([c for c in wc["calls"] if c[0] in ("alloc_key", "memcpy")] == [["memcpy", 0xA8], ["alloc_key", 1, 0x14]],
            "leader event copies 0xa8 delta bytes and allocates one 20-byte key")
    require([c[1:] for c in wc["calls"] if c[0] == "hash"] == [["0x60"] + want_hash, ["0x150"] + want_hash]
            and lead["hash"] == main["hash"] == s["hash"],
            "both withdrawal events carry the same hash: 0x421dc00 into rsp+0x60, then rsp+0x150, same arguments")
    full = result + pattern("split-result-stack", 0x168)[len(result):]
    require(lead["users"] == {"cap": 1, "len": 1, "keys": [LEADER.hex()]} and lead["delta"] == full[0xB8:0x168].hex(),
            "leader event: users [leader], delta = split result +0xb8")
    require(main["users"] == users2 and main["delta"] == result[:0xB0].hex(), "withdrawal event: users [user, vault]")
    wn = rows["withdraw_no_commission"]
    require([x["site"] for x in wn["sinks"]] == ["0x5595fcc"] and wn["sinks"][0]["hash"] == "00" * 32,
            "no leader record: only the withdrawal event")
    require(rows["withdraw_empty"]["sinks"] == [] and rows["withdraw_empty"]["end"] == "0x5596e22",
            "empty split result records nothing")
    for name, hash_mode, a, mode in GATE_AND_MODE_CASES:
        row = rows[name]
        require(row["end"] == "0x5595fd2" and len(row["sinks"]) == 1 and row["sinks"][0]["delta"] == s["delta"],
                name + ": the same vaultDeposit sink call")
        got, hashes = row["sinks"][0]["hash"], [c[1:] for c in row["calls"] if c[0] == "hash"]
        if hash_mode != 1:
            require(not hashes and got == "00" * 32, name + ": a state dword other than 1 skips 0x421dc00 (zero bytes)")
            continue
        require(hashes == [["0x150", mode, h(a), h(word_08), 0]], name + ": 0x421dc00(mode, a, [+8], 0)")
        branch = re005_branch(mode, a)
        want = (re005_arithmetic_context(a, word_08, 0) if branch == "arithmetic"
                else re005_msgpack_context(a, word_08, 0))
        require(branch in ("arithmetic", "msgpack") and got == want.hex(),
                name + ": the real 0x421dc00 bytes equal RE-005's %s reading" % branch)
    pairs = (("deposit_a_0x10000000_mode_0", "deposit_a_0x10000000_mode_2"),
             ("deposit_a_0x20000000_mode_2", "deposit_a_0x20000000_mode_3"))
    for one, two in pairs:
        require(rows[one]["sinks"][0]["hash"] != rows[two]["sinks"][0]["hash"],
                "%s and %s: the mode byte changes the 32 bytes" % (one, two))


# ---------------------------------------------------------------- the sink and its recorder
def sink_case(image, users, time, hash32, delta, mode, length=1, capacity=4, gate=0, cfg_len=0, patches=None):
    rig = Rig(image, real=[SINK, RECORDER], patches=patches)
    self_obj = rig.alloc(0xB70)
    rig.put(self_obj, pattern("recorder-member", 0xB70))
    rig.q(self_obj + 0x798, gate)                          # 2^63 = None: the event is dropped
    rec = self_obj + 0x798
    old = rig.alloc(0xF8 * capacity)
    rig.put(old, pattern("old-records", 0xF8 * capacity))
    if mode == "vec":
        rig.q(rec + 0xB0, capacity)
    else:
        rig.q(rec + 0xB0, NICHE + mode)
    rig.q(rec + 0xB8, old)
    rig.q(rec + 0xC0, length)
    rig.q(self_obj + 0xB58, cfg_len)                      # [r8+8] of the 24-byte copy of self+0xb50
    keys = rig.alloc(0x28)
    rig.put(keys, users)
    uvec, t, hs, d = rig.alloc(0x18), rig.alloc(12), rig.alloc(32), rig.alloc(0xB0)
    rig.put(uvec, struct.pack("<QQQ", len(users) // 20, keys, len(users) // 20))
    rig.put(t, time)
    rig.put(hs, hash32)
    rig.put(d, delta)
    log = []
    now = bytes.fromhex("5f5e0ff1d2c3b4a596877869")

    def memcpy(m):
        r = m.regs
        log.append(["memcpy", r[RDX]])
        m.memory.copy(r[RDI], r[RSI], r[RDX])
        r[RAX] = r[RDI]

    def clock(m):
        log.append(["clock"])
        rig.put(m.regs[RDI], now)

    def free(m):
        r = m.regs
        log.append(["free", h(r[RDI]), r[RSI], r[RDX]])

    def grow(m):
        r = m.regs
        cap, ptr, n = (rig.word(r[RDI] + 8 * i) for i in range(3))
        log.append(["grow", h(r[RDI] - self_obj), cap, n])
        new = rig.alloc(0xF8 * 2 * cap)
        m.memory.copy(new, ptr, 0xF8 * n)
        rig.q(r[RDI], 2 * cap)
        rig.q(r[RDI] + 8, new)

    def tail(name):
        def fn(m):
            log.append([name, h(m.regs[RDI])])
        return fn
    rig.hook_slot(SLOT_MEMCPY, memcpy)
    rig.hook_slot(SLOT_CLOCK, clock)
    rig.hook_slot(SLOT_FREE, free)
    rig.hook_slot(SLOT_GROW, grow)
    rig.m.calls[DROP_DELTA] = tail("drop_delta")
    rig.m.calls[DROP_RECORD] = tail("drop_record")

    def mode0(m):
        r = m.regs
        log.append(["mode0", h(r[RDI] - self_obj), rig.read(r[RSI], 12).hex(), rig.read(r[RDX], 0xF8)[:0xF4].hex()])
    rig.m.calls[MODE0_WRITER] = mode0
    rig.tails[DROP_RECORD] = tail("drop_record(tail)")
    m = rig.m
    m.regs = [POISON] * 16
    m.regs[RSP] = STACK_TOP - 0x100
    m.push(0xDEAD0000)
    for reg, value in ((RDI, self_obj), (RSI, uvec), (RDX, t), (RCX, hs), (R8, d)):
        m.regs[reg] = value
    for reg in (RBX, RBP, R12, R13, R14, R15):
        m.regs[reg] = 0x1111111111111100 + reg
    end = rig.drive(SINK, {0xDEAD0000})
    if patches is None:
        SEEN["sink"].update(m.seen)
    for reg in (RBX, RBP, R12, R13, R14, R15):
        require(m.regs[reg] == 0x1111111111111100 + reg, "callee-saved register preserved")
    cap, ptr, n = (rig.word(rec + 0xB0 + 8 * i) for i in range(3))
    appended = rig.read(ptr + 0xF8 * (n - 1), 0xF8) if mode == "vec" and n > length else None
    return {"end": h(end), "log": log, "len": n, "cap": cap,
            "record": appended[:0xF4].hex() if appended else None,
            "record_tail_untouched": appended[0xF4:] == b"\xa5" * 4 if appended else None,
            "old_kept": rig.read(ptr, 0xF8 * length) == pattern("old-records", 0xF8 * capacity)[:0xF8 * length],
            "uvec": h(uvec), "keys": h(keys)}


def sink_cases(image, rows, patches=None):
    s = rows["withdraw_commission"]["sinks"]
    out = {}
    for name, ev in (("deposit", rows["deposit"]["sinks"][0]), ("leader", s[0]), ("withdraw", s[1])):
        users = b"".join(bytes.fromhex(k) for k in ev["users"]["keys"])
        args = (users, bytes.fromhex(ev["time"]), bytes.fromhex(ev["hash"]), bytes.fromhex(ev["delta"]))
        out[name] = {"vec": sink_case(image, *args, "vec", patches=patches),
                     "vec_full": sink_case(image, *args, "vec", length=4, capacity=4, patches=patches)}
        if name == "deposit":
            out[name]["none"] = sink_case(image, *args, "vec", gate=NICHE, patches=patches)
            out[name]["mode0"] = sink_case(image, *args, 0, patches=patches)
            out[name]["mode2_unset"] = sink_case(image, *args, 2, patches=patches)
        out[name]["expected"] = {"users_words": [len(users) // 20, None, len(users) // 20],
                                 "delta": ev["delta"], "hash": ev["hash"], "time": ev["time"]}
    return out


def check_sinks(out):
    for name, row in out.items():
        exp = row["expected"]
        for kind in ("vec", "vec_full"):
            case = row[kind]
            require(case["record"] is not None, name + " " + kind + " appends one record")
            rec = bytes.fromhex(case["record"])
            n = exp["users_words"][0]
            require(struct.unpack_from("<Q", rec, 0)[0] == n and struct.unpack_from("<Q", rec, 0x10)[0] == n
                    and h(struct.unpack_from("<Q", rec, 8)[0]) == case["keys"], name + " record +0x00 users Vec")
            require(rec[0x18:0xC8].hex() == exp["delta"], name + " record +0x18 delta")
            require(rec[0xC8:0xE8].hex() == exp["hash"], name + " record +0xc8 hash")
            require(rec[0xE8:0xF4].hex() == exp["time"], name + " record +0xe8 block time")
            require(case["old_kept"] and case["record_tail_untouched"], name + " prior rows kept; pad not written")
            want = [["memcpy", 0xB0], ["clock"], ["memcpy", 0xB0], ["memcpy", 0xC8]]
            want += [["grow", "0x848", 4, 4]] if kind == "vec_full" else []
            want += [["memcpy", 0xF8]]
            require(case["log"] == want, name + " " + kind + " call order")
        require(row["vec"]["len"] == 2 and row["vec_full"]["len"] == 5 and row["vec_full"]["cap"] == 8, name + " counts")
    dep = out["deposit"]
    none = dep["none"]
    require(none["len"] == 1 and none["log"][0] == ["memcpy", 0xB0] and none["log"][1][0] == "free"
            and none["log"][1][2:] == [40, 0] and none["log"][2][0] == "drop_delta" and len(none["log"]) == 3,
            "recorder None: users freed (cap*20), delta dropped, nothing appended, no clock")
    m0 = dep["mode0"]
    require([x[0] for x in m0["log"]] == ["memcpy", "clock", "memcpy", "memcpy", "mode0", "drop_record(tail)"]
            and m0["log"][4][1] == "0x798" and m0["log"][4][2] == "5f5e0ff1d2c3b4a596877869", "mode 0 writer gets now")
    m2 = dep["mode2_unset"]
    require([x[0] for x in m2["log"]] == ["memcpy", "clock", "memcpy", "memcpy", "drop_record(tail)"],
            "mode 2 with zero length at self+0xb58 drops the record")


# ---------------------------------------------------------------- controls
def controls(image, names, rows, sinks):
    def detected(fn):
        try:
            fn()
        except (SystemExit, Halt, KeyError, AssertionError, IndexError, TypeError) as err:
            return str(err)[:120] or type(err).__name__
        return None
    originals = {0x53D3F82: 0x10, 0x5595FAB: 0xC0, 0x5595F41: 0x02, 0x5595F66: 0x01, 0x5596C9A: 0xA0,
                 0x51FB3FB: 0xB0, 0x51CA544: 0xF8, 0x51FB370: 0x71, 0x5595F75: 0x28, 0x421DC1A: 0x02}
    for va, byte in originals.items():
        require(image.blob[image.offset(va)] == byte, "control patch site %#x holds %#x" % (va, byte))
    results = []
    # serializer: move the vaultDeposit vault field from +0x10 to +0x18 (lea rcx,[rbx+0x10] at 0x53d3f7f)
    results.append(["serializer vault field +0x10 -> +0x18", detected(
        lambda: require(serialize(image, NICHE + 4, {0x53D3F82: 0x18}) == serialize(image, NICHE + 4), "changed"))])
    # A: sink receiver 0x7c0 -> 0x7c8 at 0x5595fa7 (lea rdi,[r12+0x7c0]; disp32 at +4)
    for label, patch in (("receiver base+0x7c0 -> +0x7c8", {0x5595FAB: 0xC8}),
                         ("users length 2 -> 1 at 0x5595f3c", {0x5595F41: 0x01}),
                         ("hash gate cmp [r12],1 -> 2", {0x5595F66: 0x02}),
                         ("hash a = [r12+0x28] -> [r12+0x08] (rdx load at 0x5595f71)", {0x5595F75: 0x08}),
                         ("withdraw leader key +0xa0 -> +0xa4", {0x5596C9A: 0xA4}),
                         ("0x421dc00 mode split cmp sil,2 -> 3 (mode 2 then stays arithmetic)", {0x421DC1A: 0x03})):
        results.append([label, detected(lambda p=patch: check_inner_a(inner_a_cases(image, p)))])
    # sink: delta copy length 0xb0 -> 0xa8 in the recorded path (0x51fb3fa mov edx,0xb0)
    results.append(["sink record delta copy 0xb0 -> 0xa8", detected(
        lambda: check_sinks(sink_cases(image, rows, {0x51FB3FB: 0xA8})))])
    results.append(["recorder vec stride 0xf8 -> 0xf0", detected(
        lambda: check_sinks(sink_cases(image, rows, {0x51CA544: 0xF0})))])
    results.append(["sink gate jno -> jo", detected(
        lambda: check_sinks(sink_cases(image, rows, {0x51FB370: 0x70})))])
    require(all(r[1] for r in results), "every control is detected: %r" % results)
    return results


def ranges(ran, body):
    """Collapse executed instruction addresses into [first, last] runs of consecutive decoded instructions."""
    order = {i.address: n for n, i in enumerate(body)}
    out = []
    for va in ran:
        if out and order[va] == order[int(out[-1][1], 16)] + 1:
            out[-1][1] = h(va)
        else:
            out.append([h(va), h(va)])
    return out


def run(write):
    image = load_image()
    require(hashlib.sha256(image.blob).hexdigest() == SHA, "digest")
    static = statics(image)
    names = variant_names(image)
    by_index = {r["index"]: r for r in names}
    want = {
        4: ("vaultDeposit", [["address", "vault", 0x10], ["f64", "usdc", 0x08]]),
        5: ("vaultWithdraw", [["address", "vault", 0x30], ["address", "user", 0x44], ["f64", "requestedUsd", 0x08],
                              ["f64", "commission", 0x10], ["f64", "closingCost", 0x18], ["f64", "basis", 0x20],
                              ["f64", "netWithdrawnUsd", 0x28]]),
        7: ("vaultLeaderCommission", [["address", "user", 0x10], ["f64", "usdc", 0x08]]),
        0: ("withdraw", [["f64", "usdc", 0x08], ["u64", "nonce", 0x10], ["f64", "fee", 0x18]]),
    }
    for index, (tname, fields) in want.items():
        row = by_index[index]
        got = [c for c in row["calls"] if c[0] not in ("tag", "close")]
        require(row["status"] == "returned" and row["opened"] and row["type"] == tname and got == fields,
                "variant %d is %s with %r (got %r %r)" % (index, tname, fields, row["type"], got))
    rows = inner_a_cases(image)
    check_inner_a(rows)
    sinks = sink_cases(image, rows)
    check_sinks(sinks)
    coverage = {}
    for label, starts in (("inner_a", (BODY_A,)), ("sink", (SINK, RECORDER)), ("hash", (HASH,))):
        for start in starts:
            s0, e0, body = insns(image, start)
            ran = sorted(i.address for i in body if i.address in SEEN[label])
            coverage[h(start)] = {"instructions": len(body), "executed": len(ran),
                                  "executed_ranges": ranges(ran, body)}
    ctrl = controls(image, names, rows, sinks)
    doc = {"target_sha256": SHA, "static": static, "ledger_delta_variants": names, "inner_a": rows, "coverage": coverage,
           "sink": sinks, "controls": ctrl}
    text = json.dumps(doc, indent=1, sort_keys=True) + "\n"
    path = HERE / "records.json"
    if write:
        path.write_text(text)
    else:
        require(path.read_text() == text, "records.json reproduces byte for byte")
    print("ok: %d delta variants named, %d inner-A runs, %d sink runs, %d/%d controls detected" % (
        sum(1 for r in names if r["type"]), len(rows), sum(len([k for k in v if k != "expected"]) for v in sinks.values()),
        sum(1 for r in ctrl if r[1]), len(ctrl)))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    run(parser.parse_args().write)
