#!/usr/bin/env python3
"""RE-011 #3918: run the per-receipt log scan of the three node #115 HyperEVM block builders in the offline
x86-64 interpreter.

The binary is never executed: tools/x86_115.py interprets its instruction bytes. Each builder's scan slice runs
as real code together with everything it reaches: the deposit filter 0x42100c0 (GOT 0x64e6e48) with its
decoders, scaler and map search, the CoreWriter parser 0x38bf120 (GOT 0x64e6e58) with its ABI decoder, the
disabled-set search, the action decoders and the 0x128-byte Vec::push 0x3913e20, and the 0x48-byte Vec grow
behind GOT 0x64e6e50. Stubbed: jemalloc allocate/reallocate/free, libc memcpy/memset/memcmp, the Bytes vtable
drops, std_detect, the lazy static read 0x1560a40, the built-action drop 0x38f74f0 and the parser's three user checks (`*0x64e7a30`,
0x46dc450, 0x3cb1c20; interpreted as real code in RE-011-i3918-corewriter-user-gate), which here answer
"pass" except for users listed in a case's `refuse`.

A block is a list of transactions (hash, execution-result word, logs). For each transaction the harness
writes the builder's frame slots and runs the slice from its entry to its join; the two output Vecs live in
the frame across transactions, as in the builder.

    python3 -B emulate.py            # interpret every case and compare with cases.tsv
    python3 -B emulate.py --write    # regenerate cases.tsv
"""
import argparse
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as X  # noqa: E402
from x86_115 import (RAX, RDI, RDX, RSI, RSP, R8, R14, R15, HEAP_BASE, STACK_TOP, Halt,  # noqa: E402
                     Machine, load_image)

# Per builder: slice entry and join, and the frame offsets (from rsp) the slice reads. Observed in the
# disassembly cited in README.md.
BUILDERS = {
    0x29A6B90: dict(start=0x29A84A9, end=0x29A85F8, result=0x40, logs=0x2E0, ctx=0x380, filt=0x450, map=0x8A0,
                    hype=0x3F8, disabled=0x3F0, pctx=0x280, out=0x150, reg=None),
    0x5601E50: dict(start=0x560384C, end=0x5603980, result=0x1E8, logs=0xFF0, ctx=0x1C0, filt=0x370, map=0x350,
                    hype=0x7D8, disabled=0x7D0, pctx=0x1900, out=0x90, reg=R15),
    0x5605EE0: dict(start=0x5607857, end=0x5607992, result=0x1E0, logs=0xFF0, ctx=0x1C0, filt=0x360, map=0x2F0,
                    hype=0x7C8, disabled=0x7C0, pctx=0x1900, out=0xA0, reg=R14),
}
FILTER_CALL = {0x29A857B, 0x5603919, 0x560792B}
PARSER_CALL = {0x29A85D7, 0x5603975, 0x5607987}
CHECK_SLOT, CHECK_B, CHECK_C, ACTION_DROP = 0x64E7A30, 0x46DC450, 0x3CB1C20, 0x38F74F0
REALLOC = 0x635A7A0
DETECT = 0x5CADD50
IMPORTS = {0x64DF508: "memcpy", 0x64DF750: "memset", 0x64DFB50: "memcmp"}
MARK = 0x7700000000
NICHE = 0x8000000000000000
ELEMENT, RECORD, LOG = 0x128, 0x48, 0x50
RSP0 = STACK_TOP - 0x2000

DISABLED, HYPE, NODES, LOGS, VEC_D, VEC_A = (HEAP_BASE + i * 0x1000 for i in range(6))
DATA = HEAP_BASE + 0x10000
ARENA = HEAP_BASE + 0x80000

RAW_ACTION = None   # filled from .rodata (0x456520 + 0x453180), the bytes 0x38bf120 compares topic 0 with
RECEIVED = bytes.fromhex("88a5966d370b9919b20f3e2c13ff65706f196a4e32cc2c12bf57088f88525874")
TRANSFER = bytes.fromhex("ddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef")
CORE_WRITER = b"\x33" * 20
HYPE_SYSTEM = b"\x22" * 20
TOKEN_A = b"\x11" * 19 + b"\x01"          # token 7, exponent 0
TOKEN_B = b"\x11" * 19 + b"\x02"          # token 9, exponent 2
TOKEN_MAP = sorted([(TOKEN_A, 7, 0), (TOKEN_B, 9, 2)])
HYPE_TOKEN = 150
SUCCESS, REVERT, HALT = "success", "revert", "halt"
RESULT_WORD = {SUCCESS: 3, REVERT: NICHE, HALT: NICHE + 1}


def u64(v):
    return struct.pack("<Q", v & 0xFFFFFFFFFFFFFFFF)


def word(v):
    return v.to_bytes(32, "big")


def system_address(token):
    return b"\x20" + bytes(11) + token.to_bytes(8, "big")


class Run(Machine):
    def __init__(self, image, refuse=frozenset(), patches=None):
        super().__init__(image, patches)
        self.events = []
        self.next_alloc = ARENA
        self.sizes = {}
        relative = image.relative()
        self.memory.statics.update(relative)
        text = image.named[".text"]
        starts = frozenset(s for s in image.starts if text["address"] <= s < text["address"] + text["size"])
        bss = image.named[".bss"]
        low, high = bss["address"], bss["address"] + bss["size"]
        plain = self.memory.bytes_at

        def bytes_at(addr, count):
            # .bss has no file bytes; a process starts with it zeroed (statics still win).
            if low <= addr < high and addr not in self.memory.statics:
                return bytes(count)
            return plain(addr, count)
        self.memory.bytes_at = bytes_at
        for i, slot in enumerate(IMPORTS):
            self.memory.statics[slot] = MARK + 0x10 * i
        mem, ev = self.memory, self.events

        def alloc(m):
            size = m.regs[RDI]
            m.regs[RAX] = self.bump(size)
            self.sizes[m.regs[RAX]] = size

        def realloc(m):
            old, size = m.regs[RDI], m.regs[RSI]
            new = self.bump(size)
            mem.copy(new, old, min(size, self.sizes.get(old, 0)))
            self.sizes[new] = size
            m.regs[RAX] = new

        def dealloc(m):
            ev.append("dealloc")

        def detect(m):
            m.regs[RAX] = 0
            m.regs[RDX] = 0
            m.keep_rdx = True

        def memcpy(m):
            mem.copy(m.regs[RDI], m.regs[RSI], m.regs[RDX])
            m.regs[RAX] = m.regs[RDI]

        def memset(m):
            mem.put_bytes(m.regs[RDI], bytes([m.regs[RSI] & 0xFF]) * m.regs[RDX])
            m.regs[RAX] = m.regs[RDI]

        def memcmp(m):
            a = mem.bytes_at(m.regs[RDI], m.regs[RDX])
            b = mem.bytes_at(m.regs[RSI], m.regs[RDX])
            m.regs[RAX] = 0 if a == b else (1 if a > b else 0xFFFFFFFF)

        def check_a(m):                      # multi_sig_tracker lookup: 0 = no row
            user = mem.bytes_at(m.regs[RSI], 20)
            m.regs[RAX] = 1 if (user, "multisig") in refuse else 0

        def check_b(m):                      # locus.ust lookup: 1 = user state present
            user = mem.bytes_at(m.regs[RSI], 20)
            m.regs[RAX] = 0 if (user, "unknown") in refuse else 1

        def check_c(m):                      # locus.vlt lookup: 1 = vault
            user = mem.bytes_at(m.regs[RSI], 20)
            m.regs[RAX] = 1 if (user, "vault") in refuse else 0

        def bytes_drop(m):
            ev.append("data-drop")

        def action_drop(m):
            ev.append("action-drop")

        def lazy(m):
            # 0x38c02c6 calls 0x1560a40 (GOT 0x64e0b20) on the refusal path; it reads a lazily initialised .data
            # pair and both returned registers are discarded. Modelled as already initialised, as in
            # RE-011-i3918-corewriter-user-gate.
            ev.append("lazy")

        hooks = {relative[0x64DF480]: alloc, relative[0x64DF4A0]: dealloc, relative[CHECK_SLOT]: check_a,
                 REALLOC: realloc, DETECT: detect, 0x1560A40: lazy}
        for vt in (0x64040E8, 0x64040C0, 0x6403FC0):
            hooks[relative[vt + 0x20]] = bytes_drop
        for i, name in enumerate(IMPORTS.values()):
            hooks[MARK + 0x10 * i] = {"memcpy": memcpy, "memset": memset, "memcmp": memcmp}[name]
        self.slots = hooks
        self.calls = {CHECK_B: check_b, CHECK_C: check_c, ACTION_DROP: action_drop, REALLOC: realloc,
                      DETECT: detect}
        self.real = starts - set(hooks) - set(self.calls)
        self.step_limit = 3_000_000

    def bump(self, size, align=16):
        at = (self.next_alloc + align - 1) & ~(align - 1)
        self.next_alloc = at + max(size, 1)
        if self.next_alloc >= HEAP_BASE + X.HEAP_SIZE:
            raise Halt("arena exhausted")
        return at

    def slice(self, start, end, regs, context):
        """Run builder code from `start` until control reaches `end` (the slice's join)."""
        saved = [0x1111111111111100 + r for r in range(16)]
        self.regs = list(saved)
        self.regs[RSP] = RSP0
        for reg, value in regs.items():
            self.regs[reg] = value
        pc, limit, trace = start, self.step_limit, []
        while pc != end:
            limit -= 1
            if limit < 0:
                raise Halt("step limit")
            row = self.cache.get(pc)
            if row is None:
                row = X.decode(self.read_code, pc)
                self.cache[pc] = row
            if pc in FILTER_CALL:
                trace.append(("filter", self.regs[RSI], self.memory.bytes_at(self.regs[R8], 32) == context))
            elif pc in PARSER_CALL:
                trace.append(("parser", self.regs[RDI], self.memory.bytes_at(self.regs[R8], 32) == context))
            self.steps += 1
            pc = self.step(row)
            if not (X.STACK_TOP - X.STACK_SIZE <= self.regs[RSP] <= RSP0):
                raise Halt("stack left the frame at %#x" % pc)
        if self.regs[RSP] != RSP0:
            raise Halt("unbalanced stack at the join")
        return trace


def put_map(mem, at):
    """The deposit filter's two-form token map, here its B-tree form with one leaf (RE-011-i3918-evm-deposit-
    log-filter, `put_map`)."""
    node = bytearray(0x198)
    for i, (addr, token, dec) in enumerate(TOKEN_MAP):
        node[0x10 * i:0x10 * i + 9] = u64(token) + bytes([dec & 0xFF])
        node[0xB8 + 20 * i:0xB8 + 20 * i + 20] = addr
    node[0x196:0x198] = struct.pack("<H", len(TOKEN_MAP))
    mem.put_bytes(NODES, bytes(node))
    mem.put_bytes(at, u64(NICHE) + u64(NODES) + u64(0) + u64(len(TOKEN_MAP)))


def put_logs(m, logs):
    """Write `logs` (emitter, topics, data) as 0x50-byte alloy `Log`s; returns the array address."""
    mem = m.memory
    rows = []
    for emitter, topics, data in logs:
        tp = m.bump(max(32 * len(topics), 1))
        mem.put_bytes(tp, b"".join(topics) or bytes(1))
        dp = m.bump(max(len(data), 1))
        mem.put_bytes(dp, data or bytes(1))
        rows.append(u64(len(topics)) + u64(tp) + u64(len(topics)) + u64(0x6403FC0) + u64(dp) + u64(len(data))
                    + u64(0) + emitter + bytes(4))
    base = m.bump(max(LOG * len(rows), 1))
    if rows:
        mem.put_bytes(base, b"".join(rows))
    return base


def run_block(image, builder, txs, *, disabled=(), refuse=frozenset(), cap=4, patches=None):
    b = BUILDERS[builder]
    m = Run(image, refuse, patches)
    mem = m.memory
    mem.reset()
    sp = RSP0
    put_map(mem, sp + b["map"])
    mem.put_bytes(HYPE, u64(1) + u64(HYPE_TOKEN))
    mem.put_bytes(sp + b["hype"], u64(HYPE))
    if disabled:
        node = bytearray(0xC8)
        for i, (ver, act) in enumerate(sorted(disabled)):
            node[16 * i] = ver
            node[16 * i + 8:16 * i + 16] = u64(act)
        node[0xBA:0xBC] = struct.pack("<H", len(disabled))
        mem.put_bytes(NODES + 0x400, bytes(node))
        mem.put_bytes(DISABLED, u64(NODES + 0x400) + u64(0))
    else:
        mem.put_bytes(DISABLED, u64(0) + u64(0))
    mem.put_bytes(sp + b["disabled"], u64(DISABLED))
    pctx = bytearray(0x60)
    for off, val in ((0x28, 0x1111), (0x38, 0x2222), (0x40, 0x3333)):
        pctx[off:off + 8] = u64(val)
    pctx[0x58] = 3                                    # mainnet chain byte, stored into signed actions
    mem.put_bytes(sp + b["pctx"], bytes(pctx))
    vd = m.bump(RECORD * cap) if cap else 8
    va = m.bump(ELEMENT * cap) if cap else 8
    mem.put_bytes(sp + b["out"], u64(cap) + u64(vd) + u64(0) + u64(cap) + u64(va) + u64(0))
    calls = []
    for tx_hash, result, logs in txs:
        array = put_logs(m, logs)
        mem.put_bytes(sp + b["result"], u64(RESULT_WORD[result]))
        mem.put_bytes(sp + b["logs"], u64(len(logs)) + u64(array) + u64(len(logs)))
        mem.put_bytes(sp + b["ctx"], tx_hash)
        regs = {b["reg"]: sp + b["filt"]} if b["reg"] is not None else {}
        for kind, log, same in m.slice(b["start"], b["end"], regs, tx_hash):
            # log index, and whether r8 points at 32 bytes equal to the transaction hash
            calls.append("%s:%d:%d" % (kind, (log - array) // LOG, same))
        calls.append("|")
    out = mem.bytes_at(sp + b["out"], 0x30)
    dcap, dptr, dlen, acap, aptr, alen = struct.unpack("<6Q", out)
    deposits = []
    for i in range(dlen):
        r = mem.bytes_at(dptr + RECORD * i, RECORD)
        deposits.append("%s/%d/%d/%s" % (r[:32].hex(), struct.unpack_from("<Q", r, 32)[0],
                                         struct.unpack_from("<Q", r, 40)[0], r[48:68].hex()))
    actions = []
    for i in range(alen):
        e = mem.bytes_at(aptr + ELEMENT * i, ELEMENT)
        actions.append("%02x/%s/%s" % (e[0], e[0xF0:0x104].hex(), e[0x104:0x124].hex()))
    return dict(deposits=deposits, actions=actions, calls=" ".join(calls).replace(" |", "|"),
                grown=int(dcap != cap) + 2 * int(acap != cap), steps=m.steps)


# ---- cases --------------------------------------------------------------------------------------------------

USER_A, USER_B, USER_C = b"\xa1" * 20, b"\xb2" * 20, b"\xc3" * 20


def tx_hash(n):
    return bytes((n * 37 + i) & 0xFF for i in range(32))


def raw_action(action, words, version=1):
    return bytes([version]) + action.to_bytes(3, "big") + b"".join(words)


def cw(raw, user=USER_A, emitter=CORE_WRITER, topics=None):
    data = word(0x20) + word(len(raw)) + raw + bytes(-len(raw) % 32)
    t = topics if topics is not None else [RAW_ACTION, bytes(12) + user]
    return (emitter, t, data)


def received(amount, user=USER_B):
    return (HYPE_SYSTEM, [RECEIVED, bytes(12) + user], word(amount))


def transfer(value, emitter=TOKEN_A, token=7, frm=USER_C):
    return (emitter, [TRANSFER, bytes(12) + frm, bytes(12) + system_address(token)], word(value))


def other(n):
    return (b"\x44" * 20, [bytes([n]) * 32], word(n))


E18 = 10 ** 18


def cases():
    vault = cw(raw_action(2, [bytes(12) + b"\x5a" * 20, word(1), word(250)]))          # vaultTransfer
    klass = cw(raw_action(7, [word(1_000_000), word(0)]), user=USER_B)                    # usdClassTransfer
    deleg = cw(raw_action(3, [bytes(12) + b"\x6b" * 20, word(10 ** 8), word(1)]), user=USER_C)
    bad_v = cw(raw_action(2, [bytes(12) + b"\x5a" * 20, word(1), word(250)], version=2))
    id14 = cw(raw_action(14, [word(0)] * 4))
    mixed = [vault, received(E18), transfer(500), other(1), klass, transfer(12345, TOKEN_B, 9), deleg]
    out = []
    for result in (SUCCESS, REVERT, HALT):
        out.append(("mixed-" + result, dict(txs=[(tx_hash(1), result, mixed)])))
    out.append(("no-logs", dict(txs=[(tx_hash(2), SUCCESS, [])])))
    out.append(("only-other", dict(txs=[(tx_hash(3), SUCCESS, [other(2), other(3)])])))
    out.append(("block-three-tx", dict(txs=[(tx_hash(4), SUCCESS, [klass, received(2 * E18)]),
                                            (tx_hash(5), REVERT, [vault, transfer(7)]),
                                            (tx_hash(6), SUCCESS, [transfer(9), vault])])))
    out.append(("block-halt-between", dict(txs=[(tx_hash(7), SUCCESS, [vault]), (tx_hash(8), HALT, [deleg]),
                                                (tx_hash(9), SUCCESS, [deleg])])))
    out.append(("refused-frames-continue", dict(txs=[(tx_hash(10), SUCCESS, [bad_v, id14, vault, received(0),
                                                                              klass])])))
    out.append(("disabled-continue", dict(txs=[(tx_hash(11), SUCCESS, [vault, klass, received(E18)])],
                                          disabled=[(1, 2)])))
    for why in ("multisig", "unknown", "vault"):
        out.append(("user-%s-continue" % why, dict(txs=[(tx_hash(12), SUCCESS, [vault, klass, deleg])],
                                                   refuse=frozenset({(USER_B, why)}))))
    out.append(("raw-action-from-2222", dict(txs=[(tx_hash(13), SUCCESS, [cw(raw_action(7, [word(5), word(1)]),
                                                                              emitter=HYPE_SYSTEM)])])))
    out.append(("received-from-3333", dict(txs=[(tx_hash(14), SUCCESS, [(CORE_WRITER, [RECEIVED, bytes(12) + USER_B],
                                                                         word(E18))])])))
    many = [vault, received(E18), klass, transfer(1), deleg, transfer(2), vault, received(3 * E18)]
    out.append(("grow-from-empty", dict(txs=[(tx_hash(15), SUCCESS, many), (tx_hash(16), SUCCESS, many)], cap=0)))
    out.append(("same-hash-two-tx", dict(txs=[(tx_hash(17), SUCCESS, [vault]), (tx_hash(17), SUCCESS, [klass])])))
    return out


COLUMNS = ("builder", "case", "deposits", "actions", "calls", "grown")


def encode_inputs(spec):
    """Inputs for the Rust test: txs as hash|result|logs, logs as emitter:topics(.)-joined:data, ',' between."""
    txs = []
    for h, result, logs in spec["txs"]:
        enc = ",".join("%s:%s:%s" % (e.hex(), ".".join(t.hex() for t in tp), d.hex()) for e, tp, d in logs)
        txs.append("%s|%s|%s" % (h.hex(), result, enc))
    disabled = ",".join("%d.%d" % p for p in sorted(spec.get("disabled", ())))
    refuse = ",".join("%s.%s" % (u.hex(), why) for u, why in sorted(spec.get("refuse", ())))
    return ";".join(txs), disabled, refuse


def row(builder, name, r):
    return [hex(builder), name, " ".join(r["deposits"]) or "-", " ".join(r["actions"]) or "-", r["calls"] or "-",
            str(r["grown"])]


MUTATIONS = [
    # (address, new byte, description). Each must change at least one case of the first builder.
    (0x29A84B0, 0x89, "0x29a84af js -> jns: scan reverted/halted results instead of successful ones"),
    (0x29A8589, 0x74, "0x29a8589 jne -> je: run the parser when the filter found a deposit"),
    (0x29A852B, 0x00, "0x29a8528 add r15, 0x50 -> add r15, 0: every step re-reads the first log"),
]


def static_checks(image):
    """Re-derive the static observations README.md cites; returns a list of failures."""
    bad = []

    def at(va, n):
        return image.blob[image.offset(va):image.offset(va) + n]

    def rel32(va):
        return va + 5 + struct.unpack("<i", at(va + 1, 4))[0]

    for start, end in ((0x29A6B90, 0x29A9E57), (0x5601E50, 0x5605ED6), (0x5605EE0, 0x5609DE8)):
        if tuple(image.fde(start)) != (start, end):
            bad.append("fde %#x" % start)
    relative = image.relative()
    for slot, target in ((0x64E6E48, 0x42100C0), (0x64E6E50, 0x5962AF0), (0x64E6E58, 0x38BF120)):
        if relative.get(slot) != target:
            bad.append("got %#x" % slot)
    for va, slot in ((0x29A857B, 0x64E6E48), (0x29A85A9, 0x64E6E50), (0x29A85D7, 0x64E6E58),
                     (0x5603919, 0x64E6E48), (0x5603947, 0x64E6E50), (0x5603975, 0x64E6E58),
                     (0x560792B, 0x64E6E48), (0x5607959, 0x64E6E50), (0x5607987, 0x64E6E58)):
        if at(va, 2) != b"\xff\x15" or va + 6 + struct.unpack("<i", at(va + 2, 4))[0] != slot:
            bad.append("call slot %#x" % va)
    # Transaction hash -> context slot: call, then movaps of both halves into the slot the scan reads.
    for call, target, stores in ((0x29A7AC0, 0x22DA790, {0x29A7ACC: 0x390, 0x29A7AD4: 0x380}),
                                 (0x5602E7D, 0x5ADFC70, {0x5602E89: 0x1D0, 0x5602E91: 0x1C0}),
                                 (0x5606ED5, 0x5ADFC70, {0x5606EE1: 0x1D0, 0x5606EE9: 0x1C0})):
        if at(call, 1) != b"\xe8" or rel32(call) != target:
            bad.append("hash call %#x" % call)
        if at(call + 5, 7) != bytes.fromhex("0f10000f104810"):
            bad.append("hash load %#x" % call)
        for va, off in stores.items():
            want = bytes.fromhex("0f29%02x24" % (0x8C if off & 0x10 else 0x84)) + struct.pack("<I", off)
            if at(va, 8) != want:
                bad.append("hash store %#x" % va)
    # The scan gate: cmp qword [rsp+result], 0; js join.
    for va, code in ((0x29A84A9, "48837c2440000f88"), (0x560384C, "4883bc24e8010000000f88"),
                     (0x5607857, "4883bc24e0010000000f88")):
        if at(va, len(code) // 2) != bytes.fromhex(code):
            bad.append("gate %#x" % va)
    # 0x5adfc70 repeats 0x22da790 except in its PC-relative operands (one table lea, five calls).
    a, b = at(0x22DA790, 0xEB), at(0x5ADFC70, 0xEB)
    diff = [i for i in range(0xEB) if a[i] != b[i]]
    fields = set(range(0x7, 0xB))
    for call in (0x4A, 0x73, 0x9C, 0xC9, 0xE1):
        if a[call] != 0xE8 or b[call] != 0xE8:
            bad.append("hash twin call %#x" % call)
        fields.update(range(call + 1, call + 5))
    if not set(diff) <= fields or len(diff) != 19:
        bad.append("hash twin bytes %s" % [hex(i) for i in diff])
    return bad


def main():
    global RAW_ACTION
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args()
    image = load_image()
    RAW_ACTION = b"".join(image.blob[image.offset(a):image.offset(a) + 16] for a in (0x456520, 0x453180))
    bad = static_checks(image)
    print("static checks: %s" % ("ok" if not bad else "FAILED " + ", ".join(bad)))
    rows, halts = [], 0
    for builder in BUILDERS:
        for name, spec in cases():
            kw = {k: v for k, v in spec.items() if k != "txs"}
            try:
                r = run_block(image, builder, spec["txs"], **kw)
            except (Halt, X.EvidenceError) as exc:
                halts += 1
                print("HALT %#x %s: %s" % (builder, name, exc))
                continue
            txs, disabled, refuse = encode_inputs(spec)
            rows.append(row(builder, name, r) + [txs, disabled or "-", refuse or "-"])
    header = "\t".join(COLUMNS + ("txs", "disabled", "refuse"))
    text = header + "\n" + "".join("\t".join(r) + "\n" for r in rows)
    # Same outputs from every builder for every case.
    by_case = {}
    for r in rows:
        by_case.setdefault(r[1], set()).add(tuple(r[2:]))
    differing = [k for k, v in by_case.items() if len(v) != 1]
    detected = 0
    first = list(BUILDERS)[0]
    for at, byte, why in MUTATIONS:
        changed = False
        for name, spec in cases():
            kw = {k: v for k, v in spec.items() if k != "txs"}
            base = [r for r in rows if r[0] == hex(first) and r[1] == name]
            try:
                mutant = run_block(image, first, spec["txs"], patches={at: byte}, **kw)
                mrow = row(first, name, mutant)
            except (Halt, X.EvidenceError):
                mrow = None
            if not base or mrow is None or mrow != base[0][:len(mrow)]:
                changed = True
                break
        detected += changed
        print("mutation %s: %s" % ("detected" if changed else "MISSED", why))
    print("rows %d, halts %d, builders disagreeing on %d cases, mutations detected %d/%d"
          % (len(rows), halts, len(differing), detected, len(MUTATIONS)))
    path = HERE / "cases.tsv"
    if args.write:
        path.write_text(text)
        print("wrote", path)
    elif path.read_text() != text:
        print("cases.tsv differs from a fresh interpretation")
        return 1
    return 0 if not bad and halts == 0 and not differing and detected == len(MUTATIONS) else 1


if __name__ == "__main__":
    sys.exit(main())
