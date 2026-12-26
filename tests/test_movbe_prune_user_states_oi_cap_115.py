import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import oi_cap_predicate_115  # noqa: E402
import prune_user_states_115  # noqa: E402

MODULES = (prune_user_states_115, oi_cap_predicate_115)
ADDR = 0x1000


class Memory:
    def __init__(self):
        self.data = bytearray(0x2000)

    def read(self, address, width):
        return int.from_bytes(self.data[address:address + width],
                              "little")

    def write(self, address, width, value):
        self.data[address:address + width] = \
            (value & ((1 << (8 * width)) - 1)).to_bytes(width, "little")


def run(module, hex_bytes, regs=None, mem=None):
    data = bytes.fromhex(hex_bytes) + b"\x00" * 8
    row = module.decode(lambda va, count: data[:count], 0)
    machine = module.Machine.__new__(module.Machine)
    machine.regs = [0] * 16
    machine.xmm = [0] * 16
    machine.memory = Memory()
    machine.cf = machine.zf = machine.sf = True
    machine.of = machine.pf = True
    machine.regs[1] = ADDR  # rcx points at the memory operand
    for reg, value in (regs or {}).items():
        machine.regs[reg] = value
    if mem is not None:
        machine.memory.data[ADDR:ADDR + len(mem)] = mem
    machine.step(row)
    return row, machine


class MovbeTests(unittest.TestCase):
    def test_decode_widths_and_reject_crc32_and_register(self):
        cases = {"0f38f001": 4, "0f38f101": 4, "660f38f001": 2,
                 "660f38f101": 2, "480f38f001": 8, "480f38f101": 8,
                 "440f38f001": 4,   # movbe r8d, [rcx] (REX.R)
                 "410f38f001": 4}   # movbe eax, [r9] (REX.B)
        for module in MODULES:
            for hex_bytes, width in cases.items():
                data = bytes.fromhex(hex_bytes) + b"\x00" * 8
                row = module.decode(lambda va, count: data[:count], 0)
                self.assertEqual((row.op, row.width), ("movbe", width),
                                 (module.__name__, hex_bytes))
            # F2 0F 38 F0/F1 is CRC32, F3 forms are not MOVBE,
            # and a register r/m operand is #UD.
            for hex_bytes in ("f20f38f001", "f20f38f101",
                              "f30f38f001", "0f38f0c1", "0f38f1c1"):
                data = bytes.fromhex(hex_bytes) + b"\x00" * 8
                with self.assertRaises(module.EvidenceError,
                                       msg=(module.__name__, hex_bytes)):
                    module.decode(lambda va, count: data[:count], 0)
            # Sibling bswap still decodes.
            data = bytes.fromhex("0fc8") + b"\x00" * 8
            row = module.decode(lambda va, count: data[:count], 0)
            self.assertEqual(row.op, "bswap", module.__name__)

    def test_movbe_load_store_step(self):
        # Memory bytes 01 02 03 04 05 06 07 08: a 32-bit load
        # byte-swaps to 0x01020304 and zero-extends, a 16-bit
        # load to 0x0102 keeping the upper bits, a 64-bit load
        # to 0x0102030405060708. Stores write the swapped
        # register bytes back. EFLAGS are untouched.
        raw = bytes(range(1, 9))
        for module in MODULES:
            _, m = run(module, "0f38f001", {0: 0xDEADBEEF}, raw)
            self.assertEqual(m.regs[0], 0x01020304, module.__name__)
            _, m = run(module, "660f38f001", {0: 0xDEADBEEF}, raw)
            self.assertEqual(m.regs[0], 0xDEAD0102, module.__name__)
            _, m = run(module, "480f38f001", {}, raw)
            self.assertEqual(m.regs[0], 0x0102030405060708,
                             module.__name__)
            _, m = run(module, "0f38f101", {0: 0x01020304})
            self.assertEqual(bytes(m.memory.data[ADDR:ADDR + 4]),
                             b"\x01\x02\x03\x04", module.__name__)
            _, m = run(module, "480f38f101",
                       {0: 0x0102030405060708})
            self.assertEqual(bytes(m.memory.data[ADDR:ADDR + 8]),
                             raw, module.__name__)
            self.assertTrue(m.cf and m.zf and m.sf and m.of and m.pf,
                            module.__name__)


if __name__ == "__main__":
    unittest.main()
