# SPDX-License-Identifier: MIT
"""Evaluate bounded paths of the driver FDE and the Rust object with synthetic memory."""
import struct
import capstone
import bole_rate115 as x
from unwind_compare_115 import require

CLOSED, EMPTY = 1 << 63, (1 << 63) + 1
STACK = x.STACK_TOP - 0x2000
CELL, WAKER, METER, CAPTURE = [x.HEAP_BASE + i*0x1000 for i in range(1, 5)]
PAYLOAD = bytes(range(1, 81))
# Call sites and stops are relative to each independent function start.
CALLS = {
    "pop": (0x476, 0x463, "3pop17", 0x58189f0),
    "register": (0x4b3, 0x49f, "15register_by_ref", 0x64e0518),
    "retry": (0x4c4, 0x4b0, "3pop17", 0x58189f0),
    "drop": (0x859, 0x8e9, "10drop_waker", 0x5cfd5e0),
    "lock": (0x7e0, 0x877, "9lock_slow", 0x64e01f8),
    "wait": (0x71b, 0x81b, "19wait_until_internal", 0x64e73b8),
    "unlock": (0x7f0, 0x766, "11unlock_slow", 0x64e0f38),
}
CLEANUPS = {
    "restore": (0xe63, 0xeac, "RestoreOnPending", 0x64e0528),
    "reset": (0xe8c, 0xecb, "ResetGuard", 0x64e13b0),
    "release": (0xead, 0xeeb, "11unlock_slow", 0x64e0f38),
    "discard": (0xed3, 0xf10, "10drop_waker", 0x5cfd5e0),
}
START = 0x5a34440


class Program:
    def __init__(self, raw, item=None):
        self.raw = raw
        self.rust = int(item is not None)
        self.seen = set()
        md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        md.detail = True
        self.ops = {op.address: op for op in md.disasm(raw, 0)}
        require(sum(op.size for op in self.ops.values()) == len(raw), "complete decode")
        self.calls = {}
        self.tls = set()
        for name, (native, compiled, role, addr) in (CALLS | CLEANUPS).items():
            at = compiled if item else native
            op = self.ops[at]
            require(op.mnemonic == "call", name)
            if item:
                field, = [f for f in item["fields"] if f["offset"] == at + op.size - 4]
                require(role in field["symbol"] and field["kind"] == (4 if op.size == 5 else 9)
                        and field["addend"] == -4 and op.bytes[-4:] == bytes(4), name)
            else:
                require(START + at + op.size + int.from_bytes(op.bytes[-4:], "little", signed=True)
                        == addr, name)
            self.calls[at] = name
        if item:
            for pc in (0x50e, 0x535, 0x5b9, 0x62e, 0x709):
                op = self.ops[pc]
                f, = [row for row in item["fields"] if row["offset"] == pc+3]
                require(f["kind"] == 22 and "7CONTEXT" in f["symbol"]
                        and op.op_str == "r12, qword ptr [rip]", "Tokio context")
                self.tls.add(pc)

    def step(self, m, pc):
        op = self.ops[pc]
        if pc in self.tls:
            # The synthetic saved budget is absent, so this value is never dereferenced.
            m.regs[x.R12] = x.POISON
            return pc + op.size
        if op.mnemonic == "xchg":
            reg = "r15" if self.rust else "r14"
            require(op.op_str == f"qword ptr [{reg} + 0x10], rax", "state exchange")
            row = x.Insn(pc, op.size, "xchg", ("m", x.R15 if self.rust else x.R14, None, 1, 16, 0),
                         ("r", x.RAX))
        else:
            # The evaluator models single-threaded transitions. Check the LOCK
            # prefix before decoding its arithmetic, and schedule races only
            # between instructions.
            locked = op.mnemonic.startswith("lock ")
            row = x.decode(lambda a, n: self.raw[a:a+n], pc + int(locked))
            require(row.next == pc+op.size and row.op not in ("call", "calli")
                    and locked == (row.op in ("cmpxchg", "sub", "dec")), "atomic instruction")
        return m.step(row)

    def receive(self, first, second, closed, word):
        m = x.Machine(None)
        reg, mem = m.regs, m.memory
        reg[x.RSP] = STACK
        reg[x.R14 if self.rust else x.RBP] = CAPTURE + 0x80
        mem.write(STACK + 0x10, 8, CAPTURE)
        mem.write(STACK + 0x38, 8, WAKER + 16)
        mem.write(CAPTURE + 0x80, 8, CELL)
        mem.write(CAPTURE + 0x88, 8, METER)
        mem.write(CELL + 0x1b8, 1, closed)
        mem.write(CELL + 0x1c0, 8, word)
        mem.write(METER + 16, 8, 9)
        # Model an unavailable coop context. No FS accesses are evaluated.
        mem.write(STACK + (4 if self.rust else 0x1c), 4, 2)
        pc = 0x430 if self.rust else 0x440
        stops = dict(zip((0x7b7, 0xc87, 0x961, 0xcf9) if self.rust else
                         (0x6aa, 0xc85, 0x8d1, 0xcf7), ("park", "closed", "block", "abort")))
        events = []
        for _ in range(160):
            if pc in stops:
                status = stops[pc]
                if status == "block":
                    value = second if first == EMPTY else first
                    require(mem.bytes_at(STACK + (0x170 if self.rust else 0x100), 88)
                            == struct.pack("<Q", value) + PAYLOAD, "block copy")
                return events, status, mem.read(CELL + 0x1c0, 8), mem.read(METER + 16, 8)
            self.seen.add(pc)
            if pc not in self.calls:
                pc = self.step(m, pc)
                continue
            name = self.calls[pc]
            events.append(name)
            if name in ("pop", "retry"):
                require((reg[x.RSI], reg[x.RDX]) == (CELL+0x1a0, CELL+0x80), "queue arguments")
                tag = first if name == "pop" else second
                mem.put_bytes(reg[x.RDI], struct.pack("<Q", tag) + PAYLOAD)
            elif name == "register":
                require((reg[x.RDI], reg[x.RSI]) == (CELL+0x100, STACK+(0x138 if self.rust else 0x190)),
                        "register arguments")
            else:
                require(name == "drop" and reg[x.RDI] == WAKER+16, "waker drop")
            for k in (x.RAX, x.RDX, *x.VOLATILE):
                reg[k] = x.POISON
            pc += self.ops[pc].size
        raise ValueError("receive loop exceeded bound")

    def park(self, state, guard, race, spurious, contested):
        m = x.Machine(None)
        reg, mem = m.regs, m.memory
        reg[x.RAX] = CELL
        reg[x.RSP] = STACK
        mem.write(CELL, 8, WAKER)
        mem.write(WAKER+16, 8, state)
        mem.write(WAKER+32, 1, guard)
        pc = 0x7cb if self.rust else 0x6be
        retry, bad, arm = (0x381, 0xcff, 0x7fe) if self.rust else (0x382, 0xcfd, 0x6f5)
        events = []
        for _ in range(150):
            if pc in (retry, bad):
                return events, "retry" if pc == retry else "panic", mem.read(WAKER+16, 8), mem.read(WAKER+32, 1)
            self.seen.add(pc)
            if pc == arm and race:
                mem.write(WAKER+16, 8, 2)
            if pc not in self.calls:
                pc = self.step(m, pc)
                continue
            name = self.calls[pc]
            events.append(name)
            if name == "wait":
                require((reg[x.RDI], reg[x.RSI], reg[x.RCX]) == (WAKER+24, WAKER+32, 10**9)
                        and mem.read(WAKER+16, 8) == 1, "wait arguments")
                if events.count("wait") > spurious:
                    mem.write(WAKER+16, 8, 2)
                    mem.write(WAKER+32, 1, 3 if contested else 1)
            elif name == "lock":
                require((reg[x.RDI], reg[x.RDX]) == (WAKER+32, 10**9), "slow lock arguments")
                mem.write(WAKER+32, 1, 1)
            else:
                require(name == "unlock" and (reg[x.RDI], reg[x.RSI]) == (WAKER+32, 0), "slow unlock")
                mem.write(WAKER+32, 1, 0)
            for k in (x.RAX, x.RDX, *x.VOLATILE):
                reg[k] = x.POISON
            pc += self.ops[pc].size
        raise ValueError("wait loop exceeded bound")

    def cleanup(self, pad, budget, guard):
        """Step from an LSDA handler up to the outer sampler cleanup."""
        m = x.Machine(None)
        reg, mem = m.regs, m.memory
        reg[x.RSP] = STACK
        reg[x.RAX] = CAPTURE
        reg[x.RBX if self.rust else x.R15] = WAKER+32
        mem.write(WAKER+32, 1, guard)
        mem.write(STACK + 0x38, 8, WAKER+16)
        mem.write(STACK + (4 if self.rust else 0x1c), 4, budget)
        args = {"discard": WAKER+16, "release": WAKER+32,
                "restore": STACK + (0x18 if self.rust else 0xc0),
                "reset": STACK + (0xe if self.rust else 0x170)}
        pc = pad
        events = []
        for _ in range(25):
            if pc == (0xf15 if self.rust else 0xed8):
                require(reg[x.R14 if self.rust else x.RBX] == CAPTURE, "exception pointer")
                return events, mem.read(WAKER+32, 1)
            self.seen.add(pc)
            if pc not in self.calls:
                pc = self.step(m, pc)
                continue
            name = self.calls[pc]
            events.append(name)
            require(name in args and reg[x.RDI] == args[name], "unwind arguments")
            if name == "release":
                require(reg[x.RSI] == 0, "unwind unlock")
                mem.write(WAKER+32, 1, 0)
            for k in (x.RAX, x.RDX, *x.VOLATILE):
                reg[k] = x.POISON
            pc += self.ops[pc].size
        raise ValueError("unwind path exceeded bound")
