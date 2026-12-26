"""CBW/CWDE/CDQE (98) and CWD/CDQ/CQO (99) in the node115_blst_modarith_exec
interpreter (#115). Its decode() rejected 98/99, so 66 98 / 98 /
48 98 / 66 99 / 99 / 48 99 raised Fault instead of sign-extending
the accumulator or sign-filling rdx."""
import importlib.util
import pathlib
import sys
import types
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
for _name in ("elf_index", "fde_extents"):
    sys.modules.setdefault(_name, types.SimpleNamespace(sections=lambda data: [], eh_frame_records=None))
spec = importlib.util.spec_from_file_location("node115_blst_modarith_exec", ROOT / "tools" / "node115_blst_modarith_exec.py")
mod = importlib.util.module_from_spec(spec)
sys.modules["node115_blst_modarith_exec"] = mod
spec.loader.exec_module(mod)
ENTRY = 0x400000


class _Image:
    def __init__(self, code):
        self._code = code + bytes(16)
    def byte(self, va):
        return self._code[va - ENTRY]


def run(code, rax=0, rdx=0):
    cpu = mod.Cpu(_Image(code))
    cpu.ip = ENTRY
    cpu.regs[0] = rax
    cpu.regs[2] = rdx
    cpu.cf = cpu.zf = cpu.sf = cpu.of = 1
    cpu.step()
    assert (cpu.cf, cpu.zf, cpu.sf, cpu.of) == (1, 1, 1, 1)
    return cpu.regs[0], cpu.regs[2]


class CbwCwdTest(unittest.TestCase):
    def test_cbw_cwde_cdqe(self):
        self.assertEqual(run(b"\x66\x98", rax=0x1122334455667780)[0], 0x112233445566FF80)
        self.assertEqual(run(b"\x66\x98", rax=0x112233445566777F)[0], 0x112233445566007F)
        self.assertEqual(run(b"\x98", rax=0x1122334455668000)[0], 0xFFFF8000)
        self.assertEqual(run(b"\x98", rax=0x1122334455667FFF)[0], 0x00007FFF)
        self.assertEqual(run(b"\x48\x98", rax=0x1122334480000000)[0], 0xFFFFFFFF80000000)
        self.assertEqual(run(b"\x66\x48\x98", rax=0x112233447FFFFFFF)[0], 0x000000007FFFFFFF)

    def test_cwd_cdq_cqo(self):
        self.assertEqual(run(b"\x66\x99", rax=0x8000, rdx=0x1122334455667788),
                         (0x8000, 0x112233445566FFFF))
        self.assertEqual(run(b"\x66\x99", rax=0x7FFF, rdx=0x1122334455667788),
                         (0x7FFF, 0x1122334455660000))
        self.assertEqual(run(b"\x99", rax=0x80000000, rdx=0x1122334455667788)[1], 0xFFFFFFFF)
        self.assertEqual(run(b"\x99", rax=0x7FFFFFFF, rdx=0x1122334455667788)[1], 0)
        self.assertEqual(run(b"\x48\x99", rax=0x8000000000000000)[1], 0xFFFFFFFFFFFFFFFF)
        self.assertEqual(run(b"\x66\x48\x99", rax=0x7FFFFFFFFFFFFFFF)[1], 0)


if __name__ == "__main__":
    unittest.main()
