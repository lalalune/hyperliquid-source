"""MOVAPS/MOVAPD alignment fault in the order_value_gate_115 Machine (#115).
Its two-byte handler executed 0f 28 / 66 0f 28 (load) and 0f 29 /
66 0f 29 (store) at any constant address, silently moving 16 bytes
to/from unaligned memory where the native instruction faults #GP.
MOVUPS/MOVUPD (0f 10 / 0f 11) must stay unaligned-tolerant."""
import importlib.util
import pathlib
import sys
import types
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
for _name in ("elf_index", "fde_extents"):
    sys.modules.setdefault(_name, types.SimpleNamespace(sections=lambda data: [], eh_frame_records=None))
spec = importlib.util.spec_from_file_location("order_value_gate_115", ROOT / "tools" / "order_value_gate_115.py")
mod = importlib.util.module_from_spec(spec)
sys.modules["order_value_gate_115"] = mod
spec.loader.exec_module(mod)


class _Image:
    def __init__(self, code):
        self.data = code + bytes(16)
    def fetch(self, va):
        return mod.decode(self.data, va, va)


def run(code, rax):
    machine = mod.Machine(_Image(code), 0, 1)
    machine.pc = 0
    machine.regs[0] = mod.const(rax)
    machine.xmm[0] = list(range(16))
    for i in range(64):
        machine.mem[0x10000 + i] = i
    machine.step()
    return machine


class MovapsAlignTest(unittest.TestCase):
    def test_unaligned_movaps_movapd_fault(self):
        for code in (b"\x0f\x28\x00", b"\x66\x0f\x28\x00",
                     b"\x0f\x29\x00", b"\x66\x0f\x29\x00"):
            with self.assertRaises(mod.ToolError):
                run(code, 0x10001)
            with self.assertRaises(mod.ToolError):
                run(code, 0x10008)

    def test_aligned_movaps_and_unaligned_movups_ok(self):
        self.assertEqual(run(b"\x0f\x28\x00", 0x10000).xmm[0], list(range(16)))
        self.assertEqual(run(b"\x66\x0f\x28\x00", 0x10000).xmm[0], list(range(16)))
        machine = run(b"\x0f\x29\x00", 0x10010)
        self.assertEqual([machine.mem[0x10010 + i] for i in range(16)], list(range(16)))
        self.assertEqual(run(b"\x0f\x10\x00", 0x10001).xmm[0], list(range(1, 17)))
        machine = run(b"\x0f\x11\x00", 0x10001)
        self.assertEqual([machine.mem[0x10001 + i] for i in range(16)], list(range(16)))


if __name__ == "__main__":
    unittest.main()
