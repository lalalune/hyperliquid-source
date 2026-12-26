import pathlib
import struct
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import prune_user_states_115  # noqa: E402
import quantities_price_map_115  # noqa: E402

MODULES = (prune_user_states_115, quantities_price_map_115)


def decode(module, hex_bytes):
    data = bytes.fromhex(hex_bytes) + b"\x00" * 8
    return module.decode(lambda va, count: data[:count], 0)


class FakeMemory:
    def __init__(self, value):
        self.value = value

    def bytes_at(self, address, count):
        assert address == 0x4000 and count == 16
        return self.value.to_bytes(16, "little")


def pack4(values):
    return struct.unpack("<Q", struct.pack("<q", values[0]))[0] | \
        struct.unpack("<Q", struct.pack("<q", values[1]))[0] << 64


def lanes(*values):
    return sum((v & 0xFFFFFFFF) << (32 * i) for i, v in enumerate(values))


def run(module, hex_bytes, dst, src, memory_source=False):
    row = decode(module, hex_bytes)
    machine = module.Machine.__new__(module.Machine)
    machine.regs = [0] * 16
    machine.regs[2] = 0x4000
    machine.xmm = [0] * 16
    machine.xmm[1] = dst
    machine.xmm[2] = src
    machine.memory = FakeMemory(src) if memory_source else None
    machine.cf = machine.zf = machine.sf = True
    machine.of = machine.pf = machine.af = False
    machine.step(row)
    return machine


class PmuldqTests(unittest.TestCase):
    def test_decode_and_reject_invalid_forms(self):
        for module in MODULES:
            for hex_bytes, size in (("660f3828ca", 5),
                                    ("660f38280a", 5),
                                    ("66440f3828ca", 6)):
                row = decode(module, hex_bytes)
                self.assertEqual((row.op, row.size), ("pmuldq", size))
            self.assertEqual(decode(module, "66440f3828ca").a, ("x", 9))
            for hex_bytes in ("0f3828ca", "f20f3828ca",
                              "f30f3828ca", "66f20f3828ca"):
                with self.assertRaises(module.EvidenceError):
                    decode(module, hex_bytes)
            # Sibling packed compare still decodes.
            self.assertEqual(decode(module, "660f76ca").op, "pcmpeqd")

    def test_execute_even_lanes_and_memory_source(self):
        for module in MODULES:
            # Odd dword lanes (999/888, 111/222) are ignored.
            machine = run(module, "660f3828ca",
                          lanes(2, 999, -3, 888), lanes(7, 111, 5, 222))
            self.assertEqual(machine.xmm[1], pack4((14, -15)))
            self.assertTrue(machine.cf and machine.zf and machine.sf)
            self.assertFalse(machine.of or machine.pf or machine.af)
            # Extremes and memory source.
            dst = lanes(-2147483648, 1, -2147483648, 1)
            src = lanes(-1, 1, -2147483648, 1)
            machine = run(module, "660f38280a", dst, src,
                          memory_source=True)
            self.assertEqual(machine.xmm[1],
                             pack4((2147483648, 1 << 62)))


if __name__ == "__main__":
    unittest.main()
