"""Standalone checks for MOVNTI (0F C3) in two node #115 evaluators.

tools/vault_move_115.py and tools/x86_115.py both modelled the plain
MOV store (89) but refused MOVNTI m32/m64, r32/r64 as an unsupported /
undecodable opcode, although the non-temporal hint changes no
architectural state beyond the store itself.  The shared ELF parsers
are stubbed and fake images serve only the instruction bytes, so
neither tool needs the node #115 binary.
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


x86 = load_tool("x86_115")
vault = load_tool("vault_move_115")
PRESET = (True, False, True, False, True)  # cf, zf, sf, of, pf


def flags(machine):
    return (machine.cf, machine.zf, machine.sf, machine.of, machine.pf)


def set_flags(machine):
    machine.cf, machine.zf, machine.sf, machine.of, machine.pf = PRESET


# --- x86_115: decode(read, va) + Machine.step(row) -------------------------
def run_x86(code, regs):
    machine = x86.Machine(object())
    machine.regs[RBX] = HEAP
    for reg, value in regs.items():
        machine.regs[reg] = value
    set_flags(machine)
    raw = bytes.fromhex(code)
    row = x86.decode(lambda va, count: (raw + bytes(16))[:count], CODE)
    assert machine.step(row) == CODE + len(raw), code
    assert flags(machine) == PRESET, code
    return machine


# 48 0f c3 53 08: movnti [rbx+8], rdx
m = run_x86("480fc35308", {RDX: 0x1122334455667788})
assert m.memory.read(HEAP + 8, 8) == 0x1122334455667788
# 0f c3 53 08: 32-bit store leaves the upper half of the slot alone
m.memory.write(HEAP + 8, 8, 0xDEADBEEF00000000)
m.regs[RDX] = 0xAABBCCDD11223344
raw = bytes.fromhex("0fc35308")
row = x86.decode(lambda va, count: (raw + bytes(16))[:count], CODE)
assert m.step(row) == CODE + len(raw)
assert m.memory.read(HEAP + 8, 8) == 0xDEADBEEF11223344
# 4c 0f c3 03: REX.R source r8; 49 0f c3 43 10: REX.B base r11
m = run_x86("4c0fc303", {8: 0x0102030405060708})
assert m.memory.read(HEAP, 8) == 0x0102030405060708
m = run_x86("490fc34310", {RAX: 0xFFEEDDCCBBAA9988, 11: HEAP})
assert m.memory.read(HEAP + 16, 8) == 0xFFEEDDCCBBAA9988
# SIB destination: 48 0f c3 14 0b = movnti [rbx+rcx], rdx
m = run_x86("480fc3140b", {RDX: 0x5A5A5A5A5A5A5A5A, RCX: 24})
assert m.memory.read(HEAP + 24, 8) == 0x5A5A5A5A5A5A5A5A
# control: the plain MOV store still works
m = run_x86("48895308", {RDX: 0x1122334455667788})
assert m.memory.read(HEAP + 8, 8) == 0x1122334455667788
# no register destination, no 66h/F3 form
for code in ("480fc3d0", "660fc35308", "f30fc35308", "f20fc35308"):
    raw = bytes.fromhex(code)
    try:
        x86.decode(lambda va, count: (raw + bytes(16))[:count], CODE)
    except x86.EvidenceError:
        pass
    else:
        raise AssertionError(code)


# --- vault_move_115: Machine.step(va) over a fake image --------------------
class FakeImage:
    relative = {}

    def __init__(self, code):
        self._code = code

    def code(self, va, size):
        chunk = self._code[va - CODE:va - CODE + size]
        return chunk + bytes(size - len(chunk))

    def section_of(self, at):
        return None, None

    def read(self, at, size):
        raise AssertionError("unexpected image read %#x" % at)


def run_vault(code, regs):
    machine = vault.Machine(FakeImage(bytes.fromhex(code)))
    machine.add_region(HEAP, 0x1000)
    machine.regs[RBX] = HEAP
    for reg, value in regs.items():
        machine.regs[reg] = value
    set_flags(machine)
    assert machine.step(CODE) == CODE + len(bytes.fromhex(code)), code
    assert flags(machine) == PRESET, code
    return machine


m = run_vault("480fc35308", {RDX: 0x1122334455667788})
assert m.load(HEAP + 8, 8) == 0x1122334455667788
m.store(HEAP + 8, 8, 0xDEADBEEF00000000)
m.regs[RDX] = 0xAABBCCDD11223344
m.cache.clear()
m.image = FakeImage(bytes.fromhex("0fc35308"))
set_flags(m)
assert m.step(CODE) == CODE + 4
assert m.load(HEAP + 8, 8) == 0xDEADBEEF11223344
assert flags(m) == PRESET
m = run_vault("4c0fc303", {8: 0x0102030405060708})
assert m.load(HEAP, 8) == 0x0102030405060708
m = run_vault("490fc34310", {RAX: 0xFFEEDDCCBBAA9988, 11: HEAP})
assert m.load(HEAP + 16, 8) == 0xFFEEDDCCBBAA9988
m = run_vault("480fc3140b", {RDX: 0x5A5A5A5A5A5A5A5A, RCX: 24})
assert m.load(HEAP + 24, 8) == 0x5A5A5A5A5A5A5A5A
m = run_vault("48895308", {RDX: 0x1122334455667788})  # MOV control
assert m.load(HEAP + 8, 8) == 0x1122334455667788
for code in ("480fc3d0", "660fc35308", "f30fc35308", "f20fc35308"):
    machine = vault.Machine(FakeImage(bytes.fromhex(code)))
    machine.add_region(HEAP, 0x1000)
    machine.regs[RBX] = HEAP
    try:
        machine.step(CODE)
    except vault.ToolError:
        pass
    else:
        raise AssertionError(code)

print("movnti ok")
