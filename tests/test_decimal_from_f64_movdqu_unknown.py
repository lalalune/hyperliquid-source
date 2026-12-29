"""movdqu/movq must propagate unknown operands like andps/orps do,
not crash with an untyped AttributeError/TypeError."""
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import decimal_from_f64_115 as tool  # noqa: E402


def machine(xmm0):
    m = tool.Machine.__new__(tool.Machine)
    m.image = SimpleNamespace(data=bytes(64))
    m.xmm = [xmm0] + [bytes(16)] * 15
    m.stored = []
    m.operand = lambda insn: ("m", 0)
    m.address = lambda operand: 0x1000
    m.load = lambda at, size: None
    m.read = lambda operand, bits: None
    m.store = lambda at, size, value: m.stored.append((at, size, value))
    return m


def insn():
    return SimpleNamespace(modrm=0, rep=0xF3, wide16=False)


class MovdquUnknownTests(unittest.TestCase):
    def test_movdqu_load_of_unknown_memory_is_unknown(self):
        m = machine(bytes(16))
        m.two_byte(insn(), (0x0F, 0x6F), 128, 0, 0)
        self.assertIsNone(m.xmm[0])

    def test_movdqu_store_of_unknown_register_stores_unknown(self):
        m = machine(None)
        m.two_byte(insn(), (0x0F, 0x7F), 128, 0, 0)
        self.assertEqual(m.stored, [(0x1000, 8, None), (0x1008, 8, None)])

    def test_movq_load_of_unknown_memory_is_unknown(self):
        m = machine(bytes(16))
        m.two_byte(insn(), (0x0F, 0x7E), 64, 0, 0)
        self.assertIsNone(m.xmm[0])


if __name__ == "__main__":
    unittest.main()
