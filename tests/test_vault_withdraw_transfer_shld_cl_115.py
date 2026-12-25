"""Standalone checks for SHLD r/m, r, CL (0F A5) in two node #115 evaluators.

tools/vault_withdraw_gate_115.py and tools/vaults_transfer_wrappers_115.py
both modelled SHLD imm8 (0F A4) and SHRD CL (0F AD) but refused the CL
form of SHLD as an undecodable opcode, although the double-shift
execution path already existed in both.  The shared ELF parsers are
stubbed and fake code bytes serve only the instruction, so neither tool
needs the node #115 binary.
"""
import importlib.util
import sys
import types
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CODE = 0x400000
HEAP = 0x600000000
RAX, RCX, RDX, RBX = 0, 1, 2, 3

for stub, attrs in (("elf_index", {"sections": lambda blob: []}),
                    ("fde_extents", {"eh_frame_records": lambda blob, s: (None, [])})):
    module = types.ModuleType(stub)
    for key, value in attrs.items():
        setattr(module, key, value)
    sys.modules[stub] = module


def load_tool(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


TOOLS = (load_tool("vault_withdraw_gate_115"),
         load_tool("vaults_transfer_wrappers_115"))
PRESET = (True, True, True, True, False)  # cf, zf, sf, of, pf


def flags(machine):
    return (machine.cf, machine.zf, machine.sf, machine.of, machine.pf)


def run(tool, code, regs):
    machine = tool.Machine(object())
    machine.regs[RBX] = HEAP
    for reg, value in regs.items():
        machine.regs[reg] = value
    machine.cf, machine.zf, machine.sf, machine.of, machine.pf = PRESET
    raw = bytes.fromhex(code)
    row = tool.decode(lambda va, count: (raw + bytes(16))[:count], CODE)
    assert machine.step(row) == CODE + len(raw), code
    return machine


for tool in TOOLS:
    # 48 0f a5 d0: shld rax, rdx, cl with cl=8; the low byte of rdx
    # (0x99) enters at the bottom, bit 56 of the old rax lands in CF,
    # OF is only defined for a count of 1 so the preset survives.
    m = run(tool, "480fa5d0", {RAX: 0x1122334455667788,
                               RDX: 0x99AABBCCDDEEFF00, RCX: 8})
    assert m.regs[RAX] == 0x2233445566778899, tool.__name__
    assert flags(m) == (True, False, False, True, True), tool.__name__
    # a masked-to-zero count (cl=64 at operand size 64) changes no
    # value and no flag
    m = run(tool, "480fa5d0", {RAX: 0x1122334455667788,
                               RDX: 0x99AABBCCDDEEFF00, RCX: 64})
    assert m.regs[RAX] == 0x1122334455667788, tool.__name__
    assert flags(m) == PRESET, tool.__name__
    # 0f a5 d0: 32-bit form, cl=33 masks to 1; 0x80000000 << 1 is zero
    # with CF and OF set, and the upper half of rax is cleared
    m = run(tool, "0fa5d0", {RAX: 0xDEADBEEF80000000, RDX: 0, RCX: 33})
    assert m.regs[RAX] == 0, tool.__name__
    assert flags(m) == (True, True, False, True, True), tool.__name__
    # 66 0f a5 d0: 16-bit form keeps the bits above ax
    m = run(tool, "660fa5d0", {RAX: 0xFFFFFFFFFFFF0001,
                               RDX: 0x8000, RCX: 1})
    assert m.regs[RAX] == 0xFFFFFFFFFFFF0003, tool.__name__
    assert flags(m) == (False, False, False, False, True), tool.__name__
    # 48 0f a5 53 08: shld [rbx+8], rdx, cl, cl=8
    m = run(tool, "480fa55308", {RDX: 0x99AABBCCDDEEFF00, RCX: 8})
    m.memory.write(HEAP + 8, 8, 0x1122334455667788)
    raw = bytes.fromhex("480fa55308")
    row = tool.decode(lambda va, count: (raw + bytes(16))[:count], CODE)
    assert m.step(row) == CODE + len(raw), tool.__name__
    assert m.memory.read(HEAP + 8, 8) == 0x2233445566778899, tool.__name__
    # 4c 0f a5 c0: REX.R source r8
    m = run(tool, "4c0fa5c0", {RAX: 0x1122334455667788,
                               8: 0x99AABBCCDDEEFF00, RCX: 8})
    assert m.regs[RAX] == 0x2233445566778899, tool.__name__
    # controls: the imm8 SHLD and the CL SHRD forms still work
    m = run(tool, "480fa4d008", {RAX: 0x1122334455667788,
                                 RDX: 0x99AABBCCDDEEFF00})
    assert m.regs[RAX] == 0x2233445566778899, tool.__name__
    m = run(tool, "480fadd0", {RAX: 0x1122334455667788,
                               RDX: 0x99AABBCCDDEEFF00, RCX: 8})
    assert m.regs[RAX] == 0x0011223344556677, tool.__name__

print("shld cl ok")
