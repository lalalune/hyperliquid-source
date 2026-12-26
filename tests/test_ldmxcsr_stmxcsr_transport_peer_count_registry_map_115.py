import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import transport_peer_count_115  # noqa: E402
import transport_registry_map_115  # noqa: E402

MODULES = (transport_peer_count_115, transport_registry_map_115)
BASE = 0x8000


def decode(module, hex_bytes):
    data = bytes.fromhex(hex_bytes) + b"\x00" * 8
    if module is transport_peer_count_115:
        return module.decode(data, 0, 0)
    return module.decode(lambda va, count: data[:count], 0)


class FakeMemory:
    def __init__(self):
        self.data = bytearray(0x1000)

    def read(self, addr, count):
        at = addr & 0xFFF
        return int.from_bytes(self.data[at:at + count], "little")

    def write(self, addr, count, value):
        at = addr & 0xFFF
        self.data[at:at + count] = (value & ((1 << (8 * count)) - 1)).to_bytes(
            count, "little")

    u = read

    def put(self, addr, value, count):
        self.write(addr, count, value)


def machine(module):
    m = module.Machine.__new__(module.Machine)
    m.regs = [0] * 16
    m.regs[0] = BASE
    m.xmm = [0] * 16
    m.memory = m.mem = FakeMemory()
    m.f = dict(c=1, z=1, s=0, o=0, p=1)
    m.cf = m.zf = m.pf = True
    m.sf = m.of = False
    return m


class LdmxcsrStmxcsrTests(unittest.TestCase):
    def test_decode(self):
        for module in MODULES:
            row = decode(module, "0fae10")
            self.assertEqual((row.op, row.size, row.width), ("ldmxcsr", 3, 4))
            row = decode(module, "0fae5804")
            self.assertEqual((row.op, row.size, row.width), ("stmxcsr", 4, 4))
            # Sibling SSE forms still decode.
            self.assertEqual(decode(module, "0f1000").op,
                             "movups" if module is MODULES[0] else "movx")
            self.assertEqual(decode(module, "0f57c0").op, "xorps")
            # Register operand and 66h-prefixed forms stay refused.
            with self.assertRaises(module.EvidenceError):
                decode(module, "0faed0")
            with self.assertRaises(module.EvidenceError):
                decode(module, "660fae10")

    def test_default_and_roundtrip(self):
        for module in MODULES:
            m = machine(module)
            # No mxcsr attribute yet: STMXCSR stores the reset value.
            m.step(decode(module, "0fae18"))
            self.assertEqual(m.memory.read(BASE, 4), 0x1F80)
            m.memory.write(BASE + 4, 4, 0x9FC0)
            m.step(decode(module, "0fae5004"))
            self.assertEqual(m.mxcsr, 0x9FC0)
            m.memory.write(BASE, 4, 0xDEADBEEF)
            m.step(decode(module, "0fae18"))
            self.assertEqual(m.memory.read(BASE, 4), 0x9FC0)
            # Flags are untouched.
            if module is MODULES[0]:
                self.assertEqual(m.f, dict(c=1, z=1, s=0, o=0, p=1))
            else:
                self.assertTrue(m.cf and m.zf and m.pf)
                self.assertFalse(m.sf or m.of)

    def test_reserved_bits_fault(self):
        for module in MODULES:
            m = machine(module)
            m.mxcsr = 0x1F80
            m.memory.write(BASE, 4, 0x00011F80)
            fault = module.Fault if module is MODULES[0] else module.Halt
            with self.assertRaises(fault):
                m.step(decode(module, "0fae10"))
            self.assertEqual(m.mxcsr, 0x1F80)


if __name__ == "__main__":
    unittest.main()
