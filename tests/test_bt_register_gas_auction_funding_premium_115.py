import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import funding_premium115  # noqa: E402
import gas_auction_price  # noqa: E402

TOOLS = (gas_auction_price, funding_premium115)

def run(tool, code, rax=0, rbx=0, rcx=0, rdx=0):
    blob = bytes.fromhex(code).ljust(16, b"\x90")
    row = tool.decode(lambda va, n: blob[:n], 0)
    machine = tool.Machine(None)
    machine.regs[tool.RAX] = rax
    machine.regs[tool.RBX] = rbx
    machine.regs[tool.RCX] = rcx
    machine.regs[tool.RDX] = rdx
    machine.step(row)
    return machine


class BtRegisterTests(unittest.TestCase):
    def test_bt_eax_ebx_sets_cf_from_indexed_bit(self):
        # 0F A3 D8: bt eax, ebx.
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                self.assertTrue(run(tool, "0fa3d8", rax=0x20, rbx=5).cf)
                self.assertFalse(run(tool, "0fa3d8", rax=0x20, rbx=4).cf)

    def test_bt_register_index_masked_to_operand_width(self):
        # Index 37 masks to 5 for a dword operand.
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                self.assertTrue(run(tool, "0fa3d8", rax=0x20, rbx=37).cf)

    def test_bt_rax_rbx_qword(self):
        # 48 0F A3 D8: bt rax, rbx.
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                self.assertTrue(run(tool, "480fa3d8", rax=1 << 63, rbx=63).cf)
                self.assertFalse(run(tool, "480fa3d8", rax=1 << 63, rbx=62).cf)

    def test_bt_memory_register_is_signed_bit_offset(self):
        # 0F A3 03: bt [rbx], eax. Index 40 reaches byte 5, past the
        # dword at the base; index -1 reaches the byte before it.
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                machine = tool.Machine(None)
                machine.regs[tool.RBX] = tool.HEAP_BASE + 8
                machine.regs[tool.RAX] = 40
                machine.memory.write(tool.HEAP_BASE + 13, 1, 0x01)
                blob = bytes.fromhex("0fa303").ljust(16, b"\x90")
                machine.step(tool.decode(lambda va, n: blob[:n], 0))
                self.assertTrue(machine.cf)
                machine.regs[tool.RAX] = (1 << 64) - 1
                machine.memory.write(tool.HEAP_BASE + 7, 1, 0x80)
                machine.step(tool.decode(lambda va, n: blob[:n], 0))
                self.assertTrue(machine.cf)

    def test_bt_immediate_sibling_unchanged(self):
        # 0F BA E3 05: bt ebx, 5.
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                self.assertTrue(run(tool, "0fbae305", rbx=0x20).cf)
                self.assertFalse(run(tool, "0fbae304", rbx=0x20).cf)


if __name__ == "__main__":
    unittest.main()
