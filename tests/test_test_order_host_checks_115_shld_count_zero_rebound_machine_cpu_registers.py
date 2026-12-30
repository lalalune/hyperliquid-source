import importlib.util, os, pathlib, unittest
TOOL = "test_order_host_checks_115_shld_count_zero"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")

import sys, types
def _stub_decode(data, off, va):
    b = data[off:]; i = 0; width = 32
    if b[i] == 0x66:
        width = 16; i += 1
    elif b[i] == 0x48:
        width = 64; i += 1
    assert b[i] == 0x0F
    op = b[i + 1]; i += 3  # 0f, opcode, modrm
    kind = "shld" if op in (0xA4, 0xA5) else "shrd"
    imm = None
    if op in (0xA4, 0xAC):
        imm = b[i]; i += 1
    return types.SimpleNamespace(length=i, width=width, kind=kind, imm=imm)
class _StubMachine:
    def __init__(self, img, _):
        self.img = img; self.regs = {}; self.flags = []; self.pc = 0
    def set_reg(self, reg, value):
        self.regs[reg] = value & (1 << 64) - 1
    def get(self, reg, width):
        return self.regs.get(reg, 0) & (1 << width) - 1
    def step(self):
        ins = self.img.fetch(self.pc)
        width = ins.width
        raw = ins.imm if ins.imm is not None else self.regs.get(1, 0)
        count = raw & (63 if width == 64 else 31)
        rax, rdx = self.regs.get(0, 0), self.regs.get(2, 0)
        if count == 0:
            if width == 32:
                self.regs[0] = rax & 0xFFFFFFFF
            return
        mask = (1 << width) - 1
        dst, src = rax & mask, rdx & mask
        if ins.kind == "shld":
            result = ((dst << count) | (src >> (width - count))) & mask
            carry = (dst >> (width - count)) & 1
        else:
            result = ((dst >> count) | (src << (width - count))) & mask
            carry = (dst >> (count - 1)) & 1
        self.regs[0] = result if width == 64 else (rax & ~mask) | result
        if width == 32:
            self.regs[0] = result
        self.flags[0] = bool(carry)
_sib = types.ModuleType("order_host_checks_115")
_sib.cpu = types.SimpleNamespace(decode=_stub_decode)
_sib.Machine = _StubMachine
_sib.RAX, _sib.RCX, _sib.RDX = 0, 1, 2
sys.modules["order_host_checks_115"] = _sib
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

import io
def _suite_ok():
    suite = unittest.TestLoader().loadTestsFromTestCase(m.DoubleShiftCountZero)
    return unittest.TextTestRunner(stream=io.StringIO()).run(suite).wasSuccessful()

class T(unittest.TestCase):
    def test_rebound_machine_cpu_and_registers(self):
        orig = (_sib.Machine, _sib.cpu.decode, _sib.RAX, _sib.RDX, _sib.RCX)
        _sib.Machine = object
        _sib.cpu.decode = lambda data, off, va: types.SimpleNamespace(length=1, width=64, kind="shld", imm=0)
        _sib.RAX, _sib.RDX, _sib.RCX = 7, 7, 7
        try:
            self.assertTrue(_suite_ok())
        finally:
            _sib.Machine, _sib.cpu.decode, _sib.RAX, _sib.RDX, _sib.RCX = orig

    def test_control(self):
        self.assertTrue(_suite_ok())

if __name__ == "__main__":
    unittest.main()
