import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import oi_cap_predicate_115  # noqa: E402
import oi_fold_scale_115  # noqa: E402

TOOLS = (oi_fold_scale_115, oi_cap_predicate_115,)


def run(tool, code, regs=None, flags=None):
    blob = bytes.fromhex(code).ljust(16, b"\x90")
    row = tool.decode(lambda va, n: blob[:n], 0)
    machine = tool.Machine(None)
    for reg, value in (regs or {}).items():
        machine.regs[reg] = value
    for name, value in (flags or {}).items():
        setattr(machine, name, value)
    machine.step(row)
    return machine


class XlatTests(unittest.TestCase):
    def _machine(self, tool, index):
        blob = bytes.fromhex("d7").ljust(16, b"\x90")
        row = tool.decode(lambda va, n: blob[:n], 0)
        machine = tool.Machine(None)
        machine.memory.put_bytes(tool.HEAP_BASE, bytes([0x10, 0x21, 0x32, 0x43, 0x54]))
        machine.regs[3] = tool.HEAP_BASE
        machine.regs[0] = 0xAABBCC0000000000 | index
        machine.step(row)
        return machine

    def test_xlat_indexed(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                m = self._machine(tool, 3)
                self.assertEqual(m.regs[0] & 0xFF, 0x43)
                self.assertEqual(m.regs[0] & ~0xFF, 0xAABBCC0000000000)

    def test_xlat_zero_index(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                m = self._machine(tool, 0)
                self.assertEqual(m.regs[0] & 0xFF, 0x10)


if __name__ == "__main__":
    unittest.main()
