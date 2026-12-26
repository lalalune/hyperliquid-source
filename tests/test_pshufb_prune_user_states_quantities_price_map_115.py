import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import prune_user_states_115  # noqa: E402
import quantities_price_map_115  # noqa: E402

MODULES = (prune_user_states_115, quantities_price_map_115)
DATA = bytes(0x10 + i for i in range(16))


def decode(module, hex_bytes):
    data = bytes.fromhex(hex_bytes) + b"\x00" * 8
    return module.decode(lambda va, count: data[:count], 0)


class FakeMemory:
    def __init__(self, value):
        self.value = value

    def bytes_at(self, address, count):
        assert address == 0x4000 and count == 16
        return self.value


def run(module, hex_bytes, control, memory_source=False):
    row = decode(module, hex_bytes)
    machine = module.Machine.__new__(module.Machine)
    machine.regs = [0] * 16
    machine.regs[2] = 0x4000
    machine.xmm = [0] * 16
    machine.xmm[1] = int.from_bytes(DATA, "little")
    machine.xmm[2] = int.from_bytes(control, "little")
    machine.memory = FakeMemory(control) if memory_source else None
    machine.cf = machine.zf = machine.sf = True
    machine.of = machine.pf = machine.af = False
    machine.step(row)
    return machine


class PshufbTests(unittest.TestCase):
    def test_decode_and_reject_invalid_forms(self):
        for module in MODULES:
            for hex_bytes, size in (("660f3800ca", 5),
                                    ("660f38000a", 5),
                                    ("66440f3800ca", 6)):
                row = decode(module, hex_bytes)
                self.assertEqual((row.op, row.size), ("pshufb", size))
            self.assertEqual(decode(module, "66440f3800ca").a, ("x", 9))
            # Bare form is the unmodelled MMX encoding; F2/F3 are bad.
            for hex_bytes in ("0f3800ca", "f20f3800ca",
                              "f30f3800ca", "66f20f3800ca"):
                with self.assertRaises(module.EvidenceError):
                    decode(module, hex_bytes)
            # Sibling packed shuffle still decodes.
            self.assertEqual(decode(module, "660f70ca1b").op, "pshufd")

    def test_execute_shuffle_zeroing_and_memory_source(self):
        for module in MODULES:
            control = bytes(range(15, -1, -1))
            machine = run(module, "660f3800ca", control)
            self.assertEqual(machine.xmm[1].to_bytes(16, "little"),
                             DATA[::-1])
            self.assertTrue(machine.cf and machine.zf and machine.sf)
            self.assertFalse(machine.of or machine.pf or machine.af)
            # High bit zeroes; bits 6:4 ignored, low nibble selects.
            control = bytes([0x80, 0xFF, 0x10, 0x7F] + [0] * 12)
            machine = run(module, "660f38000a", control,
                          memory_source=True)
            self.assertEqual(machine.xmm[1].to_bytes(16, "little"),
                             bytes([0, 0, DATA[0], DATA[15]] +
                                   [DATA[0]] * 12))


if __name__ == "__main__":
    unittest.main()
