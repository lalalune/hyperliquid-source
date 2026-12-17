#!/usr/bin/env python3
"""RE-012 #3911: validate the #115 peer waiter replacement trace of commit 28b04c026.

Target: Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. Static only: the binary is never
executed. Subject: research/work-items/RE-012-node115-channels/waiter-handoff.

Part 1 pins every address that packet cites with exact Capstone text inside its exact FDE, the two
slot relocations, and rel32 / `ff 15`-`ff 25` slot / RIP-relative `lea` censuses over .text.

Part 2 interprets the target bytes with tools/x86_115.py:
  register  0x5ce91b0 (only reached through slot 0x64e0518), whole, over every state word and slot
            shape, and with the WAKING bit (2) set by the clone callback, as a concurrent wake does;
  send      0x2cee110 with 0x2ccf910 executed for real (its tail-block fast path), over every waker
            state, block position, closed channel and payload reference count;
  receive   the body of 0x2ced6b0 from 0x2ced799 (after the coop-budget prologue, which reads fs:,
            outside this decoder) with 0x2ccf230 and 0x5ce91b0 executed for real. A callback of the
            displaced or the new waker can run 0x2cee110 nested on the same memory, so the
            interleavings the packet argues about are executed from target bytes only.
The one `lock xadd` (0x2cee168, f0 49 0f c1 9e 88 00 00 00) is executed here because the shared
decoder has no xadd; other bytes at that site are refused.

Part 3 applies byte patches and re-derives every row; each must change rows or be refused.

Default mode re-derives facts.tsv, vectors.tsv and controls.tsv and fails on any difference;
--write regenerates them.
"""
from __future__ import annotations

import argparse
import hashlib
import struct
import sys
from pathlib import Path

import capstone
import numpy as np

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as x  # noqa: E402

SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
REGISTER, SEND, FIND_BLOCK, POP = 0x5CE91B0, 0x2CEE110, 0x2CCF910, 0x2CCF230
RECV, RECV_BODY = 0x2CED6B0, 0x2CED799
SLOT_REGISTER, SLOT_PAYLOAD_DROP, SLOT_ABORT = 0x64E0518, 0x64E4CB8, 0x64E02E8
XADD_SITE, XADD_BYTES = 0x2CEE168, bytes.fromhex("f0490fc19e88000000")

H = x.HEAP_BASE
CHAN = H + 0x1000      # tx tail +0x80/+0x88, rx waker vtable/data/state +0x100/+0x108/+0x110,
#                        rx list head/free_head/index +0x1a0/+0x1a8/+0x1b0, rx_closed +0x1b8, permits +0x1c0
BLOCK = H + 0x2000     # 32 one-word slots, start +0x100, next +0x108, ready bits +0x110, observed tail +0x118
METER = H + 0x3000     # Arc: strong, weak, count +0x10 (the auxiliary pending count)
PAYLOAD = H + 0x3100   # Arc<Vec<u8>>-shaped: strong, weak, cap, ptr, len
SENDER = H + 0x3200    # 0x2cee110's rdi: {chan, meter}
RECEIVER = H + 0x3300  # {chan, meter}, referenced from the future at +0x8/+0x10/+0x18
FUTURE = H + 0x3400    # rbx of 0x2ced6b0: state bytes +0x20 and +0x28
WAKER = H + 0x3500     # the polling task's &Waker: {vtable, data}
VTABLES = H + 0x3600   # three four-entry vtables
USED = 0x5000
DATA = {"old": 0x0D1D, "new": 0x2E3E, "clone": 0x3C4C}
VT = {name: VTABLES + 0x20 * i for i, name in enumerate(DATA)}
ENTRIES = ("clone", "wake", "wake_by_ref", "drop")
VT_NAME = {v: k for k, v in VT.items()}
DATA_NAME = {v: k for k, v in DATA.items()}
TX_CLOSED = 1 << 33


class Mismatch(Exception):
    pass


def require(cond, what):
    if not cond:
        raise Mismatch(what)


def fresh_machine(img, patches):
    m = x.Machine(img, patches)
    m.real = frozenset((REGISTER, FIND_BLOCK, POP))
    m.memory.statics[SLOT_REGISTER] = REGISTER
    return m


class World:
    """One case: memory image, callback hooks, event log and the nested-send driver."""

    def __init__(self, m, img, patches, case):
        self.m, self.img, self.patches, self.case, self.events = m, img, patches, case, []
        m.memory.reset(USED)
        m.slots = {}
        mark = x.MARK_BASE + 0xB00
        for name in DATA:
            for index, entry in enumerate(ENTRIES):
                m.slots[mark] = self.callback(name, entry)
                m.memory.put_bytes(VT[name] + 8 * index, struct.pack("<Q", mark))
                mark += 0x10
        m.memory.statics[SLOT_PAYLOAD_DROP] = mark
        m.slots[mark] = self.on_payload_drop
        m.memory.statics[SLOT_ABORT] = mark + 0x10
        m.slots[mark + 0x10] = self.on_abort
        self.nested = None

    # -- memory views ---------------------------------------------------------------------------
    def q(self, addr):
        return self.m.memory.read(addr, 8)

    def put(self, addr, value, size=8):
        self.m.memory.write(addr, size, value)

    def waker_word(self):
        vt, data, state = self.q(CHAN + 0x100), self.q(CHAN + 0x108), self.q(CHAN + 0x110)
        return "[%s,%s,%d]" % (VT_NAME.get(vt, "-" if vt == 0 else "%#x" % vt),
                               DATA_NAME.get(data, "%#x" % data), state)

    def install(self, slot, state):
        """slot: None or a waker name; the waker word triple of the channel."""
        vt, data = (0, 0) if slot is None else (VT[slot], DATA[slot])
        self.put(CHAN + 0x100, vt)
        self.put(CHAN + 0x108, data)
        self.put(CHAN + 0x110, state)

    def channel(self, permits=0, ready=0, items=(), index=0, tail=None, rx_closed=0, meter=0, strong=1):
        """A single-block channel: start index 0, head = free_head = tail block."""
        self.m.memory.put_bytes(BLOCK, bytes(0x120))
        for slot, value in items:
            self.put(BLOCK + 8 * slot, value)
        self.put(BLOCK + 0x110, ready)
        self.put(CHAN + 0x80, BLOCK)
        self.put(CHAN + 0x88, index + len(items) if tail is None else tail)
        self.put(CHAN + 0x1A0, BLOCK)
        self.put(CHAN + 0x1A8, BLOCK)
        self.put(CHAN + 0x1B0, index)
        self.put(CHAN + 0x1B8, rx_closed, 1)
        self.put(CHAN + 0x1C0, permits)
        self.m.memory.put_bytes(METER, struct.pack("<QQQ", 1, 1, meter))
        self.m.memory.put_bytes(PAYLOAD, struct.pack("<QQQQQ", strong, 1, 0, 1, 0))
        self.m.memory.put_bytes(SENDER, struct.pack("<QQ", CHAN, METER))
        self.m.memory.put_bytes(RECEIVER, struct.pack("<QQ", CHAN, METER))
        self.m.memory.put_bytes(WAKER, struct.pack("<QQ", VT["new"], DATA["new"]))
        self.install(None, 0)

    def summary(self):
        return "waker%s permits=%d meter=%d tail=%d index=%d ready=%#x strong=%d" % (
            self.waker_word(), self.q(CHAN + 0x1C0), self.q(METER + 0x10), self.q(CHAN + 0x88),
            self.q(CHAN + 0x1B0), self.q(BLOCK + 0x110), self.q(PAYLOAD))

    # -- hooks ----------------------------------------------------------------------------------
    def callback(self, name, entry):
        def hook(cpu):
            data = cpu.regs[x.RDI]
            self.events.append("%s.%s(%s)@%s" % (name, entry, DATA_NAME.get(data, "%#x" % data), self.waker_word()))
            action = self.case.get("on", {}).get("%s.%s" % (name, entry))
            if action == "set_waking":
                self.put(CHAN + 0x110, self.q(CHAN + 0x110) | 2)
            elif action == "send":
                self.send_nested(cpu)
            if entry == "clone":
                cpu.regs[x.RAX], cpu.regs[x.RDX] = VT["clone"], DATA["clone"]
                cpu.keep_rdx = True
        return hook

    def on_payload_drop(self, cpu):
        at = cpu.regs[x.RDI]
        require(self.q(at) == PAYLOAD and self.q(PAYLOAD) == 0, "drop_slow(&payload) after the last reference")
        self.events.append("payload.drop_slow")

    def on_abort(self, cpu):
        raise x.Panicked("abort slot 0x64e02e8")

    # -- drivers --------------------------------------------------------------------------------
    def execute(self, m, pc, top, saved, limit=20000):
        steps = 0
        while pc != x.RETURN_SENTINEL:
            steps += 1
            require(steps < limit, "step limit at %#x" % pc)
            if pc == XADD_SITE:
                require(bytes(m.read_code(pc, 9)) == XADD_BYTES, "xadd encoding at %#x" % pc)
                at = m.regs[x.R14] + 0x88
                old = m.memory.read(at, 8)
                m.memory.write(at, 8, old + m.regs[x.RBX])
                m.regs[x.RBX] = old
                m.unsupported_flags.update(("cf", "of", "zf", "sf", "pf"))
                pc += 9
                continue
            row = m.cache.get(pc)
            if row is None:
                row = x.decode(m.read_code, pc)
                m.cache[pc] = row
            pc = m.step(row)
        require(m.regs[x.RSP] == top and all(m.regs[r] == v for r, v in saved.items()), "ABI on return")

    def call(self, m, entry, args, rsp):
        m.regs = [x.POISON] * 16
        for reg in x.CALLEE_SAVED:
            m.regs[reg] = 0x2222222222222200 + reg
        for reg, value in args.items():
            m.regs[reg] = value
        m.regs[x.RSP] = rsp
        m.push(x.RETURN_SENTINEL)
        self.execute(m, entry, rsp, {reg: m.regs[reg] for reg in x.CALLEE_SAVED})
        return m.regs[x.RAX], m.regs[x.RDX]

    def send_nested(self, cpu):
        if self.nested is None:
            n = fresh_machine(self.img, self.patches)
            n.memory, n.slots = self.m.memory, self.m.slots
            self.nested = n
        self.events.append("send{")
        rsp = (cpu.regs[x.RSP] - 0x1000) & ~0xF
        al, _ = self.call(self.nested, SEND, {x.RDI: SENDER, x.RSI: PAYLOAD}, rsp)
        self.events.append("}=%d" % (al & 0xFF))

    def run_receive(self):
        """Enter 0x2ced6b0 at 0x2ced799 with the state-0 values its prologue leaves (budget unconstrained)."""
        m = self.m
        mem = m.memory
        mem.put_bytes(FUTURE, struct.pack("<QQQQ", RECEIVER, RECEIVER, RECEIVER, RECEIVER) + b"\x00" * 16)
        saved = {x.RBX: 0x3333333333333303, x.R12: 0x333333333333330C, x.R13: 0x333333333333330D,
                 x.R14: 0x333333333333330E, x.R15: 0x333333333333330F, x.RBP: 0x3333333333333305}
        top = x.STACK_TOP - 0x100
        m.regs = [x.POISON] * 16
        m.regs[x.RSP] = top
        m.push(x.RETURN_SENTINEL)
        for reg in (x.RBP, x.R15, x.R14, x.R13, x.R12, x.RBX):  # prologue push order
            m.push(saved[reg])
        m.regs[x.RSP] -= 0x18
        rsp = m.regs[x.RSP]
        mem.write(rsp + 6, 1, 0)                  # [rsp+6] = bpl, [rsp+7] = r14b (0x2ced78f, 0x2ced794)
        mem.write(rsp + 7, 1, 0)
        mem.write(rsp + 8, 8, FUTURE + 0x20)      # 0x2ced6e7
        m.regs[x.RBX], m.regs[x.R12], m.regs[x.R13] = FUTURE, RECEIVER, WAKER
        m.regs[x.R14], m.regs[x.RBP], m.regs[x.R15] = 0, 0, WAKER  # 0x2ced744..0x2ced74a values
        self.execute(m, RECV_BODY, top, saved)
        rax, rdx = m.regs[x.RAX], m.regs[x.RDX]
        if rax & 0xFF == 1:
            result = "Pending"
        else:
            require(rax == 0, "poll result word")
            result = "Ready(%s)" % ("None" if rdx == 0 else "Some(payload)" if rdx == PAYLOAD else "%#x" % rdx)
        return "%s bytes(+0x20,+0x28)=%d,%d" % (result, mem.read(FUTURE + 0x20, 1), mem.read(FUTURE + 0x28, 1))


# ---------------------------------------------------------------------------------------------
# Cases. Every waker callback is a hook; `on` names a callback that also acts.

REGISTER_CASES = [
    ("waiting_empty", dict(slot=None, state=0)),
    ("waiting_replace_old", dict(slot="old", state=0)),
    ("waiting_replace_old_wake_during_clone", dict(slot="old", state=0, on={"new.clone": "set_waking"})),
    ("waiting_empty_wake_during_clone", dict(slot=None, state=0, on={"new.clone": "set_waking"})),
    ("waking", dict(slot="old", state=2)),
    ("registering", dict(slot="old", state=1)),
    ("registering_waking", dict(slot="old", state=3)),
]
SEND_CASES = [
    ("open_waiting_waker", dict(slot="clone", state=0)),
    ("open_waiting_no_waker", dict(slot=None, state=0)),
    ("open_registering", dict(slot="clone", state=1)),
    ("open_waking", dict(slot="clone", state=2)),
    ("open_registering_waking", dict(slot="clone", state=3)),
    ("open_position_5", dict(slot="clone", state=0, index=5, permits=10, meter=5)),
    ("closed_last_reference", dict(slot="clone", state=0, permits=1, strong=1)),
    ("closed_shared_reference", dict(slot="clone", state=0, permits=1, strong=2)),
    ("permits_at_limit", dict(slot="clone", state=0, permits=0xFFFFFFFFFFFFFFFE)),
]
RECEIVE_CASES = [
    ("send_in_old_drop", dict(slot="old", on={"old.drop": "send"})),
    ("no_send_replace_old", dict(slot="old")),
    ("send_in_new_clone", dict(slot="old", on={"new.clone": "send"})),
    ("send_in_new_clone_empty_slot", dict(slot=None, on={"new.clone": "send"})),
    ("first_registration_no_send", dict(slot=None)),
    ("value_already_queued", dict(slot="old", items=[(0, PAYLOAD)], ready=1, permits=2, meter=1)),
    ("tx_closed_empty", dict(slot="old", ready=TX_CLOSED)),
    ("rx_closed_idle", dict(slot="old", rx_closed=1)),
    ("rx_closed_permit_held", dict(slot="old", rx_closed=1, permits=2)),
]


def channel_args(case):
    return {k: case[k] for k in ("permits", "ready", "items", "index", "rx_closed", "meter", "strong") if k in case}


def render(img, patches=None):
    rows = []
    m = fresh_machine(img, patches)
    for name, case in REGISTER_CASES:
        w = World(m, img, patches, case)
        w.channel()
        w.install(case["slot"], case["state"])
        before = w.waker_word()
        w.call(m, REGISTER, {x.RDI: CHAN + 0x100, x.RSI: WAKER}, x.STACK_TOP - 0x100)
        rows.append("register\t%s\t%s\t%s\t%s\t%s" % (
            name, before, ",".join("%s:%s" % kv for kv in sorted(case.get("on", {}).items())) or "-",
            " ; ".join(w.events) or "-", w.waker_word()))
    for name, case in SEND_CASES:
        w = World(m, img, patches, case)
        w.channel(**channel_args(case))
        w.install(case["slot"], case["state"])
        before = w.summary()
        try:
            al, _ = w.call(m, SEND, {x.RDI: SENDER, x.RSI: PAYLOAD}, x.STACK_TOP - 0x100)
            result = "al=%d" % (al & 0xFF)
        except x.Panicked as error:
            result = "panicked: %s" % error
        slot_word = w.q(BLOCK + 8 * case.get("index", 0))
        rows.append("send\t%s\t%s\t-\t%s\t%s slot[%d]=%s %s" % (
            name, before, " ; ".join(w.events) or "-", result, case.get("index", 0),
            "payload" if slot_word == PAYLOAD else "%#x" % slot_word, w.summary()))
    for name, case in RECEIVE_CASES:
        w = World(m, img, patches, case)
        w.channel(**channel_args(case))
        w.install(case["slot"], 0)
        before = w.summary()
        result = w.run_receive()
        rows.append("receive\t%s\t%s\t%s\t%s\t%s %s" % (
            name, before, ",".join("%s:%s" % kv for kv in sorted(case.get("on", {}).items())) or "-",
            " ; ".join(w.events) or "-", result, w.summary()))
    return rows


HEADER = "part\tcase\tbefore\tcallback_actions\tevents\tafter"

# ---------------------------------------------------------------------------------------------
# Part 1: static facts and censuses.

CS = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
CS.detail = True


def text(insn):
    s = ("%s %s" % (insn.mnemonic, insn.op_str)).strip()
    for op in insn.operands:
        if op.type == capstone.x86.X86_OP_MEM and op.mem.base == capstone.x86.X86_REG_RIP:
            s += " => %#x" % (insn.address + insn.size + op.mem.disp)
    return s


FDES = {0x2ACCEE0: 0x2AD0DB0, 0x2AD0DB0: 0x2AD4DB7, 0x2CE0DE0: 0x2CE0F3C, 0x2CED6B0: 0x2CED915,
        0x2CCF230: 0x2CCF3C3, 0x5CE91B0: 0x5CE94B1, 0x2E075F0: 0x2E079F6, 0x2CEE110: 0x2CEE23E,
        0x2CCF910: 0x2CCFAC2, 0x5A8E7C0: 0x5A8E7F9, 0x2CED920: 0x2CEDA34}
FACTS = {
    # selectors -> select poll -> metered receive
    0x2AD01F5: "call 0x2ce0de0",
    0x2AD421D: "call 0x2ce0de0",
    0x2CE0EA7: "mov rsi, qword ptr [r14]",
    0x2CE0EAA: "mov rdi, r15",
    0x2CE0EAD: "call 0x2ced6b0",
    0x2CE0EC7: "mov rsi, qword ptr [r14]",
    0x2CE0ECA: "mov rdi, r15",
    0x2CE0ECD: "call 0x2ced6b0",
    # receive body
    0x2CED6D8: "mov r12, qword ptr [rbx]",
    0x2CED713: "mov qword ptr [rbx + 0x18], r12",
    0x2CED744: "mov r13, r15",
    0x2CED747: "xor r14d, r14d",
    0x2CED74A: "xor ebp, ebp",
    0x2CED799: "mov r15, qword ptr [r12]",
    0x2CED79D: "lea r12, [r15 + 0x1a0]",
    0x2CED7A4: "lea rsi, [r15 + 0x80]",
    0x2CED7AE: "call 0x2ccf230",
    0x2CED7B3: "cmp rax, 1",
    0x2CED7B7: "je 0x2ced7de",
    0x2CED7B9: "lea rdi, [r15 + 0x100]",
    0x2CED7C0: "mov rsi, r13",
    0x2CED7C3: "call qword ptr [rip + 0x37f2d4f] => 0x64e0518",
    0x2CED7D3: "call 0x2ccf230",
    0x2CED7DC: "jne 0x2ced805",
    0x2CED7DE: "test rdx, rdx",
    0x2CED7E3: "lock sub qword ptr [r15 + 0x1c0], 2",
    0x2CED7F2: "mov byte ptr [rbx + 0x20], 1",
    0x2CED7F6: "mov rax, qword ptr [rbx + 8]",
    0x2CED7FA: "mov rax, qword ptr [rax + 8]",
    0x2CED7FE: "lock dec qword ptr [rax + 0x10]",
    0x2CED805: "cmp byte ptr [r15 + 0x1b8], 1",
    0x2CED816: "cmp rax, 2",
    0x2CED82E: "test bpl, bpl",
    0x2CED87F: "mov byte ptr [rbx + 0x20], 3",
    0x2CED883: "mov byte ptr [rbx + 0x28], 3",
    # pop
    0x2CCF37F: "mov rax, qword ptr [rcx + 0x110]",
    0x2CCF386: "bt eax, edx",
    0x2CCF38E: "mov rdx, qword ptr [rcx + rdx*8]",
    0x2CCF392: "inc qword ptr [rbx + 0x10]",
    0x2CCF3A1: "shr rax, 0x21",
    # register (slot 0x64e0518)
    0x5CE91C5: "lock cmpxchg qword ptr [rdi + 0x10], rcx",
    0x5CE91CB: "cmp rax, 2",
    0x5CE91D4: "jne 0x5ce9263",
    0x5CE91E4: "call qword ptr [rax]",
    0x5CE91E6: "mov r12, qword ptr [rbx]",
    0x5CE91E9: "mov r15, qword ptr [rbx + 8]",
    0x5CE91ED: "mov qword ptr [rbx], rax",
    0x5CE91F0: "mov qword ptr [rbx + 8], rdx",
    0x5CE91FB: "lock cmpxchg qword ptr [rbx + 0x10], rdx",
    0x5CE9201: "jne 0x5ce9220",
    0x5CE920B: "call qword ptr [r12 + 0x18]",
    0x5CE9219: "call qword ptr [rax + 0x10]",
    0x5CE921C: "pause",
    0x5CE9235: "mov qword ptr [rcx], 0",
    0x5CE923E: "xchg qword ptr [rcx + 0x10], rax",
    0x5CE924E: "call qword ptr [r12 + 8]",
    0x5CE925B: "call qword ptr [r14 + 8]",
    # one-word send
    0x2E07761: "call 0x2cee110",
    0x2E0776A: "cmp al, 5",
    0x2CEE11D: "lock inc qword ptr [rbx + 0x10]",
    0x2CEE130: "test al, 1",
    0x2CEE138: "cmp rax, -2",
    0x2CEE146: "lock cmpxchg qword ptr [r14 + 0x1c0], rcx",
    0x2CEE168: "lock xadd qword ptr [r14 + 0x88], rbx",
    0x2CEE174: "call 0x2ccf910",
    0x2CEE183: "mov qword ptr [rax + rdx*8], rcx",
    0x2CEE189: "shl r15, cl",
    0x2CEE18C: "lock or qword ptr [rax + 0x110], r15",
    0x2CEE1A3: "or rcx, 2",
    0x2CEE1A7: "lock cmpxchg qword ptr [r14 + 0x110], rcx",
    0x2CEE1BA: "jne 0x2cee207",
    0x2CEE1BC: "mov rcx, qword ptr [r14 + 0x100]",
    0x2CEE1C3: "mov rdi, qword ptr [r14 + 0x108]",
    0x2CEE1CA: "mov qword ptr [r14 + 0x100], 0",
    0x2CEE1D7: "xchg qword ptr [r14 + 0x110], rdx",
    0x2CEE1E3: "call qword ptr [rcx + 8]",
    0x2CEE1EF: "lock dec qword ptr [rsi]",
    0x2CEE1FA: "call qword ptr [rip + 0x37f6ab8] => 0x64e4cb8",
    0x2CEE200: "lock dec qword ptr [rbx + 0x10]",
    0x2CEE205: "xor eax, eax",
    0x2CEE211: "call qword ptr [rip + 0x37f20d1] => 0x64e02e8",
    0x2CCF928: "sub rax, qword ptr [rcx + 0x100]",
    0x5A8E7E6: "mov esi, 0x28",
    # the 16-byte sender of the parent packet: another block type and bitmap
    0x2CED986: "call 0x2ccfe50",
    0x2CED9A0: "lock or qword ptr [rax + 0x210], r15",
}
CALLERS = {0x2CE0DE0: [0x2AD01F5, 0x2AD421D], 0x2CED6B0: [0x2CE0EAD, 0x2CE0ECD], 0x2CEE110: [0x2E07761],
           0x2CCF230: [0x2C90676, 0x2CDA9C3, 0x2CDAA26, 0x2CED7AE, 0x2CED7D3], 0x5CE91B0: [], 0x5A8E7C0: []}
SLOTS = {SLOT_REGISTER: REGISTER, SLOT_PAYLOAD_DROP: 0x5A8E7C0}


def static_rows(img):
    rows = []
    bodies = {}
    for lo, hi in sorted(FDES.items()):
        require(img.exact_fde(lo) == (lo, hi), "FDE %#x" % lo)
        data = img.blob[img.offset(lo):img.offset(hi)]
        insns = {i.address: i for i in CS.disasm(data, lo)}
        require(sum(i.size for i in insns.values()) == hi - lo, "gap-free decode of %#x" % lo)
        bodies[lo] = insns
        rows.append("fde\t%#x\t%#x\t%d\t%d insns" % (lo, hi, hi - lo, len(insns)))
    owners = sorted(FDES)
    for va, want in sorted(FACTS.items()):
        fde = max(s for s in owners if s <= va)
        require(va < FDES[fde] and va in bodies[fde], "%#x not an instruction start in FDE %#x" % (va, fde))
        got = text(bodies[fde][va])
        require(got == want, "%#x: %r" % (va, got))
        rows.append("fact\t%#x\t%#x\t%s" % (fde, va, want))
    relative = img.relative()
    for slot, target in sorted(SLOTS.items()):
        require(relative.get(slot) == target, "slot %#x" % slot)
        others = sorted(s for s, v in relative.items() if v == target)
        rows.append("slot\t%#x\tRELATIVE %#x\tslots naming it: %s" % (slot, target, ",".join("%#x" % s for s in others)))
    return rows


def census_rows(img):
    base, data = img.text_bytes()
    a = np.frombuffer(data, dtype=np.uint8)
    n = len(a) - 8
    head = a[:n]
    rows = []

    def targets(at, opcode_len, size):
        d = (a[at + opcode_len].astype(np.int64) | (a[at + opcode_len + 1].astype(np.int64) << 8)
             | (a[at + opcode_len + 2].astype(np.int64) << 16) | (a[at + opcode_len + 3].astype(np.int64) << 24))
        d = np.where(d >= 1 << 31, d - (1 << 32), d)
        return base + at + size + d

    branch_at = np.nonzero((head == 0xE8) | (head == 0xE9))[0]
    branch_to = targets(branch_at, 1, 5)
    lea_at = np.nonzero(((head & 0xFB) == 0x48) & (a[1:n + 1] == 0x8D) & ((a[2:n + 2] & 0xC7) == 0x05))[0]
    lea_to = targets(lea_at, 3, 7)
    for target, want in sorted(CALLERS.items()):
        got = [base + int(i) for i in branch_at[branch_to == target]]
        require(got == want, "rel32 references to %#x: %s" % (target, [hex(v) for v in got]))
        leas = [base + int(i) for i in lea_at[lea_to == target]]
        require(not leas, "lea references to %#x" % target)
        rows.append("census\trel32_to\t%#x\t%s\tlea none" % (target, ",".join("%#x" % v for v in got) or "none"))
    slot_at = np.nonzero((head == 0xFF) & ((a[1:n + 1] == 0x15) | (a[1:n + 1] == 0x25)))[0]
    slot_to = targets(slot_at, 2, 6)
    for slot in sorted(SLOTS):
        got = [base + int(i) for i in slot_at[slot_to == slot]]
        rows.append("census\tslot_users\t%#x\t%d\t%s" % (slot, len(got), ",".join("%#x" % v for v in got)))
        for lo in (0x2ACCEE0, 0x2AD0DB0, 0x2CED6B0, 0x2CEE110):
            inside = [v for v in got if lo <= v < FDES[lo]]
            rows.append("census\tslot_users_in_fde\t%#x\t%#x\t%s" % (slot, lo, ",".join("%#x" % v for v in inside) or "none"))
    return rows


# ---------------------------------------------------------------------------------------------
# Part 3: byte-patch controls.

CONTROLS = [
    ("release_branch_inverted", {0x5CE9201: 0x74}, 0x75),        # jne -> je after the release CAS
    ("old_waker_woken_not_dropped", {0x5CE920F: 0x08}, 0x18),    # call [r12+0x18] -> [r12+8]
    ("waking_arm_consumes", {0x5CE921B: 0x08}, 0x10),            # call [rax+0x10] -> [rax+8]
    ("failed_release_skips_old", {0x5CE9249: 0xEB}, 0x74),       # je -> jmp over the old wake
    ("send_wake_drops", {0x2CEE1E5: 0x18}, 0x08),                # call [rcx+8] -> [rcx+0x18]
    ("send_ready_bit_elsewhere", {0x2CEE190: 0x18}, 0x10),       # lock or [rax+0x110] -> [rax+0x118]
    ("send_takes_when_busy", {0x2CEE1BA: 0x74}, 0x75),           # jne -> je after fetch_or(2)
    ("repoll_removed", {0x2CED7D3 + i: 0x90 for i in range(5)}, None),  # second pop -> nops (subject's control)
    ("repoll_result_ignored", {0x2CED7DC: 0xEB}, 0x75),          # jne -> jmp after the second pop
    ("meter_incremented", {0x2CED801: 0x40}, 0x48),              # lock dec [rax+0x10] -> lock inc
    ("xadd_site_changed", {0x2CEE16B: 0xC0}, 0xC1),              # refused by the local xadd step
]


def control_rows(img, vectors):
    rows = []
    for name, patch, original in CONTROLS:
        if original is not None:
            for va in patch:
                require(img.blob[img.offset(va)] == original, "control %s original byte" % name)
        else:
            require(bytes(img.blob[img.offset(0x2CED7D3):img.offset(0x2CED7D3) + 5]) == bytes.fromhex("e8581afeff"),
                    "control %s original bytes" % name)
        try:
            got = render(img, patch)
            changed = [row.split("\t")[1] for row, base in zip(got, vectors) if row != base]
            require(changed or len(got) != len(vectors), "control %s changed nothing" % name)
            result = "changed %d/%d rows: %s" % (len(changed), len(vectors), ",".join(changed))
        except (x.Halt, x.Panicked, x.EvidenceError, Mismatch) as error:
            result = "rejected: %s: %s" % (type(error).__name__, str(error)[:70])
        rows.append("%s\t%s\t%s" % (name, ",".join("%#x=%02x" % kv for kv in sorted(patch.items())), result))
    return rows


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args()
    blob = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(hashlib.sha256(blob).hexdigest() == SHA256, "target digest")
    img = x.Image(blob)
    vectors = render(img)
    outputs = {"facts.tsv": static_rows(img) + census_rows(img), "vectors.tsv": [HEADER] + vectors,
               "controls.tsv": control_rows(img, vectors)}
    status = 0
    for name, rows in outputs.items():
        data = "\n".join(rows) + "\n"
        if args.write:
            (HERE / name).write_text(data)
        elif not (HERE / name).exists() or (HERE / name).read_text() != data:
            print("DIFF " + name)
            status = 1
    print("facts %d, vectors %d, controls %d" % (len(outputs["facts.tsv"]), len(vectors), len(outputs["controls.tsv"])))
    print("FAIL" if status else ("WROTE" if args.write else "PASS"))
    return status


if __name__ == "__main__":
    sys.exit(main())
