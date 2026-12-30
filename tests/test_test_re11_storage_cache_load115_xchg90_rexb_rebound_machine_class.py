import importlib.util, os, pathlib, unittest
TOOL = "test_re11_storage_cache_load115_xchg90_rexb"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")

import sys, types
SIB = "re11_storage_cache_load115"
_sib = types.ModuleType(SIB)
exec(
    "class Machine:\n"
    "    def __init__(self, img):\n"
    "        self.img = img\n"
    "        self.regs = [0] * 16\n"
    "    def step(self, va):\n"
    "        data = self.img.code(va, 16)\n"
    "        i = 0; size = 32; rex = 0\n"
    "        if data[i] == 0x66:\n"
    "            size = 16; i += 1\n"
    "        if 0x40 <= data[i] <= 0x4f:\n"
    "            rex = data[i]; i += 1\n"
    "            if rex & 8 and size != 16:\n"
    "                size = 64\n"
    "        if data[i] == 0x90 and rex & 1:\n"
    "            mask = (1 << size) - 1\n"
    "            a = self.regs[0] & mask; b = self.regs[8] & mask\n"
    "            if size == 16:\n"
    "                self.regs[0] = (self.regs[0] & ~mask) | b\n"
    "                self.regs[8] = (self.regs[8] & ~mask) | a\n"
    "            else:\n"
    "                self.regs[0] = b; self.regs[8] = a\n"
    "        return va + i + 1\n",
    _sib.__dict__,
)
sys.modules[SIB] = _sib
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

import io
class _NoopMachine:
    def __init__(self, img):
        self.regs = [0] * 16
    def step(self, va):
        return va + 1

def _run_suite(rebind):
    saved = _sib.Machine
    if rebind:
        _sib.Machine = _NoopMachine
    try:
        suite = unittest.TestLoader().loadTestsFromTestCase(m.TestRexB0x90Xchg)
        return unittest.TextTestRunner(stream=io.StringIO()).run(suite).wasSuccessful()
    finally:
        _sib.Machine = saved

class T(unittest.TestCase):
    def test_rebound_machine_cannot_swap_under_test(self):
        self.assertTrue(_run_suite(True))

    def test_control(self):
        self.assertTrue(_run_suite(False))

if __name__ == "__main__":
    unittest.main()
