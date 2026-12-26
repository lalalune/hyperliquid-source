import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import oi_cap_predicate_115  # noqa: E402
import oi_price_gate_115  # noqa: E402

MODULES = (oi_cap_predicate_115, oi_price_gate_115)
DST = 0xA3A2A1A0A3A2A1A0 | 0xA7A6A5A4A7A6A5A4 << 64
SRC = 0xB3B2B1B0B3B2B1B0 | 0xB7B6B5B4B7B6B5B4 << 64
MEM = 0xC7C6C5C4C3C2C1C0
MASK64 = (1 << 64) - 1


def decode(module, hex_bytes):
    data = bytes.fromhex(hex_bytes) + b"\x00" * 8
    return module.decode(lambda va, count: data[:count], 0)


class FakeMemory:
    def read(self, address, count):
        assert address == 0x4000 and count == 8
        return MEM


def run(module, hex_bytes):
    row = decode(module, hex_bytes)
    machine = module.Machine.__new__(module.Machine)
    machine.regs = [0] * 16
    machine.regs[2] = 0x4000
    machine.xmm = [0] * 16
    machine.xmm[1] = DST
    machine.xmm[2] = SRC
    machine.memory = FakeMemory()
    machine.cf = machine.zf = machine.sf = True
    machine.of = machine.pf = machine.af = False
    machine.step(row)
    return row, machine


class MovhlpsMovlhpsTests(unittest.TestCase):
    def test_decode_and_reject_prefixed_forms(self):
        for module in MODULES:
            for hex_bytes, op in (("0f12ca", "movhlps"), ("0f16ca", "movlhps"),
                                  ("0f120a", "movlps"), ("0f160a", "movhps")):
                row = decode(module, hex_bytes)
                self.assertEqual((row.op, row.a, row.size), (op, ("x", 1), 3),
                                 (module.__name__, hex_bytes))
            self.assertEqual(decode(module, "440f12ca").a, ("x", 9))
            self.assertEqual(decode(module, "410f16d0").b, ("x", 8))
            # 66/F2/F3 forms are other instructions, not these.
            for hex_bytes in ("660f12ca", "660f16ca", "f20f12ca",
                              "f30f12ca", "f30f16ca"):
                with self.assertRaises(module.EvidenceError,
                                       msg=(module.__name__, hex_bytes)):
                    decode(module, hex_bytes)
            # Sibling store form keeps its register-operand rejection.
            with self.assertRaises(module.EvidenceError):
                decode(module, "0f17ca")

    def test_register_forms_preserve_untouched_half(self):
        for module in MODULES:
            _, machine = run(module, "0f12ca")  # movhlps xmm1, xmm2
            self.assertEqual(machine.xmm[1], (DST & ~MASK64) | (SRC >> 64),
                             module.__name__)
            self.assertEqual(machine.xmm[2], SRC)
            _, machine = run(module, "0f16ca")  # movlhps xmm1, xmm2
            self.assertEqual(machine.xmm[1],
                             (DST & MASK64) | ((SRC & MASK64) << 64),
                             module.__name__)
            self.assertEqual(machine.xmm[2], SRC)
            self.assertTrue(machine.cf and machine.zf and machine.sf)
            self.assertFalse(machine.of or machine.pf or machine.af)

    def test_memory_forms_preserve_untouched_half(self):
        for module in MODULES:
            _, machine = run(module, "0f120a")  # movlps xmm1, [rdx]
            self.assertEqual(machine.xmm[1], (DST & ~MASK64) | MEM,
                             module.__name__)
            _, machine = run(module, "0f160a")  # movhps xmm1, [rdx]
            self.assertEqual(machine.xmm[1], (DST & MASK64) | (MEM << 64),
                             module.__name__)


if __name__ == "__main__":
    unittest.main()
