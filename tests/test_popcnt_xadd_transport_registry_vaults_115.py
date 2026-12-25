import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import transport_registry_map_115  # noqa: E402
import vaults_transfer_wrappers_115  # noqa: E402
TOOLS = (transport_registry_map_115, vaults_transfer_wrappers_115)
def window(raw):
    data = bytes(raw) + bytes(16)
    return lambda va, count: data[va:va + count]
class XaddByteTests(unittest.TestCase):
    def test_decode_byte_and_word_xadd(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                row = tool.decode(window([0x0F, 0xC0, 0xC3]), 0)
                self.assertEqual((row.op, row.width), ("xadd", 1))
                row = tool.decode(window([0x48, 0x0F, 0xC1, 0xC3]), 0)
                self.assertEqual((row.op, row.width), ("xadd", 8))
    def test_aliased_register_keeps_sum(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                machine = tool.Machine(None)
                machine.regs[tool.RAX] = 5
                machine.step(tool.Insn(0, 5, "xadd", ("r", tool.RAX), ("r", tool.RAX), width=8))
                self.assertEqual(machine.regs[tool.RAX], 10)
    def test_popcnt(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                row = tool.decode(window([0xF3, 0x48, 0x0F, 0xB8, 0xC3]), 0)
                self.assertEqual((row.op, row.width), ("popcnt", 8))
                machine = tool.Machine(None)
                machine.regs[tool.RBX] = 0b1011
                machine.step(tool.Insn(0, 5, "popcnt", ("r", tool.RAX), ("r", tool.RBX), width=8))
                self.assertEqual(machine.regs[tool.RAX], 3)
                self.assertFalse(machine.zf)
    def test_byte_xadd_carry(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                machine = tool.Machine(None)
                machine.regs[tool.RAX] = 1
                machine.regs[tool.RBX] = 0xFF
                machine.step(tool.Insn(0, 5, "xadd", ("r", tool.RBX), ("r", tool.RAX), width=1))
                self.assertEqual(machine.regs[tool.RBX] & 0xFF, 0)
                self.assertEqual(machine.regs[tool.RAX] & 0xFF, 0xFF)
                self.assertTrue(machine.cf); self.assertTrue(machine.zf)
if __name__ == "__main__":
    unittest.main()
