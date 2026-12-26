"""CBW/CWDE/CDQE (98) and CWD/CDQ/CQO (99) in the action_wire_typed_data_115
interpreter (#115). Its step() raised Unsupported on 98/99 (and on
66 98/66 99 at the operand-size prefix gate), so those forms never
sign-extended the accumulator or sign-filled rdx."""
import importlib.util
import pathlib
import sys
import types
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
for _name in ("elf_index", "fde_extents"):
    sys.modules.setdefault(_name, types.ModuleType(_name))
spec = importlib.util.spec_from_file_location("action_wire_typed_data_115", ROOT / "tools" / "action_wire_typed_data_115.py")
mod = importlib.util.module_from_spec(spec)
sys.modules["action_wire_typed_data_115"] = mod
spec.loader.exec_module(mod)
ENTRY = 0x400000


class _Image:
    def __init__(self, code):
        self._code = code + bytes(16)
    def read(self, va, n):
        return self._code[va - ENTRY:va - ENTRY + n]


def run(code, rax=0, rdx=0):
    machine = mod.Machine(_Image(code), 0)
    machine.regs[0] = rax
    machine.regs[2] = rdx
    machine.zf, machine.cf = 1, 0
    machine.step(ENTRY)
    assert (machine.zf, machine.cf) == (1, 0)
    return machine.regs[0], machine.regs[2]


class CbwCwdTest(unittest.TestCase):
    def test_cbw_cwde_cdqe(self):
        self.assertEqual(run(b"\x66\x98", rax=0x1122334455667780)[0], 0x112233445566FF80)
        self.assertEqual(run(b"\x66\x98", rax=0x112233445566777F)[0], 0x112233445566007F)
        self.assertEqual(run(b"\x98", rax=0x1122334455668000)[0], 0xFFFF8000)
        self.assertEqual(run(b"\x98", rax=0x1122334455667FFF)[0], 0x00007FFF)
        self.assertEqual(run(b"\x48\x98", rax=0x1122334480000000)[0], 0xFFFFFFFF80000000)
        self.assertEqual(run(b"\x66\x48\x98", rax=0x112233447FFFFFFF)[0], 0x000000007FFFFFFF)

    def test_cwd_cdq_cqo(self):
        self.assertEqual(run(b"\x66\x99", rax=0x8000, rdx=0x1122334455667788), (0x8000, 0x112233445566FFFF))
        self.assertEqual(run(b"\x66\x99", rax=0x7FFF, rdx=0x1122334455667788), (0x7FFF, 0x1122334455660000))
        self.assertEqual(run(b"\x99", rax=0x80000000, rdx=0x1122334455667788)[1], 0xFFFFFFFF)
        self.assertEqual(run(b"\x99", rax=0x7FFFFFFF, rdx=0x1122334455667788)[1], 0)
        self.assertEqual(run(b"\x48\x99", rax=0x8000000000000000)[1], 0xFFFFFFFFFFFFFFFF)
        self.assertEqual(run(b"\x66\x48\x99", rax=0x7FFFFFFFFFFFFFFF)[1], 0)


if __name__ == "__main__":
    unittest.main()
