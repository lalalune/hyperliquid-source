import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import hl_quantities_deploy_dispatch_115  # noqa: E402
import hl_quantities_ring_map_115  # noqa: E402
import quantities_dispatch115  # noqa: E402
import quantities_price_map_115  # noqa: E402
import quantity_pass_x86_115  # noqa: E402

TOOLS = (
    hl_quantities_deploy_dispatch_115,
    quantities_dispatch115,
    hl_quantities_ring_map_115,
    quantities_price_map_115,
    quantity_pass_x86_115,
)


class _Image:
    def relative(self):
        return {}


def run(tool, code, rax, rbx):
    window = bytes(code) + bytes(16)
    insn = tool.decode(lambda va, n: window[:n], 0)
    machine = tool.Machine(_Image())
    machine.regs[tool.RAX] = rax
    machine.regs[tool.RBX] = rbx
    machine.step(insn)
    return insn, machine


def run_mem(tool, code, data, index, base_offset=0):
    window = bytes(code) + bytes(16)
    insn = tool.decode(lambda va, n: window[:n], 0)
    machine = tool.Machine(_Image())
    machine.memory.put_bytes(tool.HEAP_BASE, bytes(data))
    machine.regs[tool.RAX] = tool.HEAP_BASE + base_offset
    machine.regs[tool.RBX] = index & 0xFFFFFFFFFFFFFFFF
    machine.step(insn)
    return machine


class BtBtrQuantitiesTests(unittest.TestCase):
    def test_decode_names(self):
        cases = [(0xA3, "bt"), (0xAB, "bts"), (0xB3, "btr"), (0xBB, "btc")]
        for tool in TOOLS:
            for opcode, name in cases:
                with self.subTest(tool=tool.__name__, opcode=hex(opcode)):
                    window = bytes([0x48, 0x0F, opcode, 0xD8]) + bytes(16)
                    insn = tool.decode(lambda va, n: window[:n], 0)
                    self.assertEqual(insn.op, name)
            for modrm, name in ((0xE0, "bt"), (0xE8, "bts"),
                                (0xF0, "btr"), (0xF8, "btc")):
                with self.subTest(tool=tool.__name__, modrm=hex(modrm)):
                    window = bytes([0x48, 0x0F, 0xBA, modrm, 0x03]) + bytes(16)
                    insn = tool.decode(lambda va, n: window[:n], 0)
                    self.assertEqual(insn.op, name)

    def test_register_forms(self):
        # bt/bts/btr/btc rax, rbx with rbx=3.
        cases = [(0xA3, 0xFF, 0xFF, True), (0xAB, 0xF7, 0xFF, False),
                 (0xB3, 0xFF, 0xF7, True), (0xBB, 0xF7, 0xFF, False),
                 (0xBB, 0xFF, 0xF7, True)]
        for tool in TOOLS:
            for opcode, value, expected, cf in cases:
                with self.subTest(tool=tool.__name__, opcode=hex(opcode)):
                    _, machine = run(tool, [0x48, 0x0F, opcode, 0xD8], value, 3)
                    self.assertEqual(machine.regs[tool.RAX], expected)
                    self.assertEqual(machine.cf, cf)

    def test_memory_index_not_masked(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                data = [0x01] + [0] * 7 + [0x03] + [0] * 7
                machine = run_mem(tool, [0x48, 0x0F, 0xA3, 0x18], data, 64)
                self.assertTrue(machine.cf)
                self.assertEqual(machine.memory.read(tool.HEAP_BASE + 8, 1), 0x03)
                machine = run_mem(tool, [0x48, 0x0F, 0xB3, 0x18], data, 64)
                self.assertTrue(machine.cf)
                self.assertEqual(machine.memory.read(tool.HEAP_BASE, 1), 0x01)
                self.assertEqual(machine.memory.read(tool.HEAP_BASE + 8, 1), 0x02)
                machine = run_mem(tool, [0x48, 0x0F, 0xAB, 0x18], data, 65)
                self.assertTrue(machine.cf)
                machine = run_mem(tool, [0x48, 0x0F, 0xBB, 0x18], data, 66)
                self.assertFalse(machine.cf)
                self.assertEqual(machine.memory.read(tool.HEAP_BASE + 8, 1), 0x07)

    def test_memory_negative_index(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                data = [0] * 7 + [0x01] + [0] * 8
                machine = run_mem(tool, [0x48, 0x0F, 0xA3, 0x18], data, -8,
                                  base_offset=8)
                self.assertTrue(machine.cf)
                machine = run_mem(tool, [0x48, 0x0F, 0xB3, 0x18], data, -8,
                                  base_offset=8)
                self.assertTrue(machine.cf)
                self.assertEqual(machine.memory.read(tool.HEAP_BASE + 7, 1), 0x00)

    def test_immediate_forms(self):
        cases = [(0xE0, 0xFF, 0xFF, True), (0xE8, 0xF7, 0xFF, False),
                 (0xF0, 0xFF, 0xF7, True), (0xF8, 0xF7, 0xFF, False)]
        for tool in TOOLS:
            for modrm, value, expected, cf in cases:
                with self.subTest(tool=tool.__name__, modrm=hex(modrm)):
                    _, machine = run(tool, [0x48, 0x0F, 0xBA, modrm, 0x03],
                                     value, 0)
                    self.assertEqual(machine.regs[tool.RAX], expected)
                    self.assertEqual(machine.cf, cf)


if __name__ == "__main__":
    unittest.main()
