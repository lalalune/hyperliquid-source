import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import prune_user_states_115  # noqa: E402
import quantities_price_map_115  # noqa: E402

MODULES = (prune_user_states_115, quantities_price_map_115)
DEST = bytes(0x10 + i for i in range(16))
SRC = bytes(0xA0 + i for i in range(16))


def decode(module, hex_bytes):
    data = bytes.fromhex(hex_bytes) + b"\x00" * 8
    return module.decode(lambda va, count: data[:count], 0)


class FakeMemory:
    def __init__(self, value):
        self.value = value

    def bytes_at(self, address, count):
        assert address == 0x4000 and count == 16
        return self.value


def run(module, hex_bytes, mask, memory_source=False):
    row = decode(module, hex_bytes)
    machine = module.Machine.__new__(module.Machine)
    machine.regs = [0] * 16
    machine.regs[2] = 0x4000
    machine.xmm = [0] * 16
    machine.xmm[0] = int.from_bytes(mask, "little")
    machine.xmm[1] = int.from_bytes(DEST, "little")
    machine.xmm[2] = int.from_bytes(SRC, "little")
    machine.memory = FakeMemory(SRC) if memory_source else None
    machine.cf = machine.zf = machine.sf = True
    machine.of = machine.pf = machine.af = False
    machine.step(row)
    return machine


class PblendvbTests(unittest.TestCase):
    def test_decode_and_reject_invalid_forms(self):
        for module in MODULES:
            for hex_bytes, size in (("660f3810ca", 5),
                                    ("660f38100a", 5),
                                    ("66440f3810ca", 6)):
                row = decode(module, hex_bytes)
                self.assertEqual((row.op, row.size), ("pblendvb", size))
            self.assertEqual(decode(module, "66440f3810ca").a, ("x", 9))
            for hex_bytes in ("0f3810ca", "f20f3810ca",
                              "f30f3810ca", "66f20f3810ca"):
                with self.assertRaises(module.EvidenceError):
                    decode(module, hex_bytes)
            self.assertEqual(decode(module, "660f76ca").op, "pcmpeqd")

    def test_execute_mask_memory_source_and_flags(self):
        for module in MODULES:
            # Only the mask sign bit matters: 0x7f keeps, 0x80/0xff take.
            mask = bytes([0x7F, 0x80, 0xFF, 0x00] + [0x80, 0x01] * 6)
            machine = run(module, "660f3810ca", mask)
            expected = bytes(SRC[i] if mask[i] & 0x80 else DEST[i]
                             for i in range(16))
            self.assertEqual(machine.xmm[1].to_bytes(16, "little"),
                             expected)
            self.assertTrue(machine.cf and machine.zf and machine.sf)
            self.assertFalse(machine.of or machine.pf or machine.af)
            machine = run(module, "660f38100a", bytes([0xFF] * 16),
                          memory_source=True)
            self.assertEqual(machine.xmm[1].to_bytes(16, "little"), SRC)


if __name__ == "__main__":
    unittest.main()
