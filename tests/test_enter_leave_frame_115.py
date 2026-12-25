"""Standalone checks for the ENTER/LEAVE frame forms modelled by
tools/send_to_evm_data_json_115.py and tools/tracker_lookup_watermark_115.py.

send_to_evm_data_json carries its own decoder/evaluator, so it runs
against a fake image that only serves instruction bytes. The tracker
subclasses the shared evaluator (decimal_scaled_u64), which is stubbed
with just the register/memory surface its Machine.step override uses,
so neither tool needs the node #115 binary.
"""
import importlib.util
import struct
import sys
import types
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CODE = 0x400000
STACK = 0x7FF00000


def load_tool(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# --- send_to_evm_data_json_115: own decoder + Machine -----------------------
for stub in ("elf_index", "fde_extents"):
    sys.modules[stub] = types.ModuleType(stub)
send = load_tool("send_to_evm_data_json_115")


class FakeImage:
    def __init__(self, code):
        self._code = code

    def code(self, va, size):
        chunk = self._code[va - CODE:va - CODE + size]
        return chunk + bytes(size - len(chunk))

    def section_of(self, at):
        return None, None


def send_machine(code):
    m = send.Machine(FakeImage(code))
    m.regs[4] = STACK          # rsp
    m.regs[5] = 0x1122334455667788  # rbp
    return m


def word(m, at):
    return m.load(at, 8)


# ENTER 0x20, 0: push rbp, rbp = rsp, rsp -= 0x20
m = send_machine(bytes.fromhex("c8200000"))
assert m.step(CODE) == CODE + 4
assert word(m, STACK - 8) == 0x1122334455667788
assert m.regs[5] == STACK - 8 and m.regs[4] == STACK - 8 - 0x20

# ENTER 0x10, 2: also copies one display pointer from [rbp-8], then frame
m = send_machine(bytes.fromhex("c8100002"))
m.store(m.regs[5] - 8, 8, 0xAABBCCDDEEFF0011)
assert m.step(CODE) == CODE + 4
assert word(m, STACK - 8) == 0x1122334455667788
assert word(m, STACK - 16) == 0xAABBCCDDEEFF0011
assert word(m, STACK - 24) == STACK - 8
assert m.regs[5] == STACK - 8 and m.regs[4] == STACK - 24 - 0x10

# Level is masked to 5 bits: imm8 0x21 behaves as level 1 (frame push only)
m = send_machine(bytes.fromhex("c8000021"))
m.step(CODE)
assert word(m, STACK - 16) == STACK - 8
assert m.regs[5] == STACK - 8 and m.regs[4] == STACK - 16

# 66h ENTER 0x10, 0: 2-byte bp push, rsp drops by 2 + 0x10
m = send_machine(bytes.fromhex("66c8100000"))
assert m.step(CODE) == CODE + 5
assert m.load(STACK - 2, 2) == 0x7788
assert m.regs[5] == STACK - 2 and m.regs[4] == STACK - 2 - 0x10

# LEAVE: rsp = rbp, rbp = pop
m = send_machine(bytes.fromhex("c9"))
m.regs[5] = STACK - 0x40
m.store(STACK - 0x40, 8, 0x99AABBCCDDEEFF00)
assert m.step(CODE) == CODE + 1
assert m.regs[5] == 0x99AABBCCDDEEFF00 and m.regs[4] == STACK - 0x38

# 66h LEAVE: 2-byte pop into bp, upper rbp preserved
m = send_machine(bytes.fromhex("66c9"))
m.regs[5] = STACK - 0x40
m.store(STACK - 0x40, 2, 0xBEEF)
assert m.step(CODE) == CODE + 2
assert m.regs[5] == (STACK - 0x40 & ~0xFFFF) | 0xBEEF
assert m.regs[4] == STACK - 0x40 + 2

# --- tracker_lookup_watermark_115: shared evaluator stubbed -----------------
class ToolError(Exception):
    pass


class Done(Exception):
    pass


class BaseMachine:
    def __init__(self, image):
        self.image = image
        self.regs = [0] * 16
        self.known = [0] * 16
        self.mem = {}
        self.flags = [None] * 5
        self.pc = CODE
        self.seen = set()

    def set_reg(self, reg, value):
        self.regs[reg] = value & ((1 << 64) - 1)
        self.known[reg] = (1 << 64) - 1

    def get(self, reg, bits, rex=1):
        mask = (1 << bits) - 1
        return self.regs[reg] & mask if self.known[reg] & mask == mask else None

    def put(self, reg, bits, value, rex=1):
        if bits >= 32:
            self.known[reg] = 0
            if value is not None:
                self.regs[reg] = value & ((1 << 64) - 1 if bits == 64 else 0xFFFFFFFF)
                self.known[reg] = (1 << 64) - 1
            return
        mask = (1 << bits) - 1
        self.known[reg] &= ~mask
        if value is not None:
            self.regs[reg] = (self.regs[reg] & ~mask) | (value & mask)
            self.known[reg] |= mask

    def load(self, at, size):
        if any(at + i not in self.mem for i in range(size)):
            return None
        return int.from_bytes(bytes(self.mem[at + i] for i in range(size)), "little")

    def store(self, at, size, value):
        for i in range(size):
            if value is None:
                self.mem.pop(at + i, None)
            else:
                self.mem[at + i] = (value >> (8 * i)) & 0xFF

    def spill(self, at, reg, size):
        for i in range(size):
            if (self.known[reg] >> (8 * i)) & 0xFF == 0xFF:
                self.mem[at + i] = (self.regs[reg] >> (8 * i)) & 0xFF
            else:
                self.mem.pop(at + i, None)

    def step(self):
        raise ToolError("not modelled")


cpu = types.ModuleType("decimal_scaled_u64")
cpu.ToolError, cpu.Done, cpu.Machine = ToolError, Done, BaseMachine
cpu.fail = lambda message: (_ for _ in ()).throw(ToolError(message))
cpu.U64 = (1 << 64) - 1
cpu.STACK, cpu.INPUT, cpu.RETURN_MARK = STACK, 0x71000000, 0x60000000
cpu.RAX, cpu.RCX, cpu.RDX, cpu.RBX, cpu.RSP, cpu.RBP, cpu.RSI, cpu.RDI = range(8)
cpu.R8, cpu.R9 = 8, 9
cpu.CALLER_SAVED = (0, 1, 2, 6, 7, 8, 9)
sys.modules["decimal_scaled_u64"] = cpu
tracker = load_tool("tracker_lookup_watermark_115")


class TrackerImage:
    def __init__(self, code):
        self.data = code

    def file_offset(self, va):
        return va - CODE

    def fetch(self, va):
        raise ToolError("shared decoder refuses this form")


def tracker_machine(code):
    m = tracker.Machine(TrackerImage(code), {}, {})
    m.set_reg(cpu.RSP, STACK)
    m.set_reg(cpu.RBP, 0x1122334455667788)
    return m


# ENTER 0x20, 0
m = tracker_machine(bytes.fromhex("c8200000"))
m.step()
assert m.load(STACK - 8, 8) == 0x1122334455667788
assert m.regs[cpu.RBP] == STACK - 8 and m.regs[cpu.RSP] == STACK - 8 - 0x20
assert m.pc == CODE + 4

# ENTER 0x10, 2: display copy + frame push, same layout as send_to_evm
m = tracker_machine(bytes.fromhex("c8100002"))
m.store(0x1122334455667788 - 8, 8, 0xAABBCCDDEEFF0011)
m.step()
assert m.load(STACK - 16, 8) == 0xAABBCCDDEEFF0011
assert m.load(STACK - 24, 8) == STACK - 8
assert m.regs[cpu.RBP] == STACK - 8 and m.regs[cpu.RSP] == STACK - 24 - 0x10

# 66h ENTER / LEAVE round trip at 2-byte width
m = tracker_machine(bytes.fromhex("66c8100000"))
m.step()
assert m.load(STACK - 2, 2) == 0x7788
assert m.regs[cpu.RBP] == STACK - 2 and m.regs[cpu.RSP] == STACK - 2 - 0x10
assert m.pc == CODE + 5

m = tracker_machine(bytes.fromhex("c9"))
m.set_reg(cpu.RBP, STACK - 0x40)
m.store(STACK - 0x40, 8, 0x99AABBCCDDEEFF00)
m.step()
assert m.regs[cpu.RBP] == 0x99AABBCCDDEEFF00
assert m.regs[cpu.RSP] == STACK - 0x38 and m.pc == CODE + 1

m = tracker_machine(bytes.fromhex("66c9"))
m.set_reg(cpu.RBP, STACK - 0x40)
m.store(STACK - 0x40, 2, 0xBEEF)
m.step()
assert m.regs[cpu.RBP] == (STACK - 0x40 & ~0xFFFF) | 0xBEEF
assert m.regs[cpu.RSP] == STACK - 0x40 + 2 and m.pc == CODE + 2

print("enter/leave frame forms PASS")
