import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import mid_market_order_builder_115  # noqa: E402
import oi_fold_scale_115  # noqa: E402

MODULES = (mid_market_order_builder_115, oi_fold_scale_115)
# Low bytes 01..08 (dest) and a1..a8 (source); high bytes are poison
# that PUNPCKLBW must ignore.
DEST = 0xFFFFFFFFFFFFFFFF0807060504030201
SRC = 0xEEEEEEEEEEEEEEEEA8A7A6A5A4A3A2A1
EXPECTED = 0xA808A707A606A505A404A303A202A101


def decode(module, hex_bytes):
    data = bytes.fromhex(hex_bytes) + b"\x00" * 8
    return module.decode(lambda va, count: data[:count], 0)


class FakeMemory:
    def bytes_at(self, addr, count):
        return SRC.to_bytes(16, "little")[:count]


def run(module, hex_bytes):
    row = decode(module, hex_bytes)
    machine = module.Machine.__new__(module.Machine)
    machine.regs = [0x1000] * 16
    machine.xmm = [0] * 16
    machine.xmm[0] = DEST
    machine.xmm[1] = SRC
    machine.xmm[8] = DEST
    machine.xmm[9] = SRC
    machine.memory = FakeMemory()
    machine.cf = machine.zf = machine.sf = True
    machine.of = machine.pf = True
    machine.step(row)
    return row, machine


class PunpcklbwTests(unittest.TestCase):
    def test_decode_and_reject_invalid_forms(self):
        cases = {"660f60c1": "punpcklbw",    # punpcklbw xmm0, xmm1
                 "66440f60c1": "punpcklbw",  # REX.R: xmm8 dest
                 "66410f60c1": "punpcklbw",  # REX.B: xmm9 source
                 "660f6001": "punpcklbw"}    # punpcklbw xmm0, [rcx]
        for module in MODULES:
            for hex_bytes, op in cases.items():
                self.assertEqual(decode(module, hex_bytes).op, op,
                                 (module.__name__, hex_bytes))
            # Bare 0F 60 is MMX PUNPCKLBW; F2/F3 forms do not exist.
            for hex_bytes in ("0f60c1", "f20f60c1", "f30f60c1"):
                with self.assertRaises(module.EvidenceError,
                                       msg=(module.__name__, hex_bytes)):
                    decode(module, hex_bytes)
            # Neighbouring unpack forms still decode.
            for hex_bytes, op in (("660f61c1", "punpcklwd"),
                                  ("660f62c1", "punpckldq"),
                                  ("660f68c1", "punpckhbw"),
                                  ("660f6cc1", "punpcklqdq")):
                self.assertEqual(decode(module, hex_bytes).op, op,
                                 (module.__name__, hex_bytes))

    def test_interleaves_low_bytes(self):
        for module in MODULES:
            _, machine = run(module, "660f60c1")
            self.assertEqual(machine.xmm[0], EXPECTED, module.__name__)
            self.assertTrue(machine.cf and machine.zf and machine.sf
                            and machine.of and machine.pf)
            # Memory source and extended registers give the same result.
            _, machine = run(module, "660f6001")
            self.assertEqual(machine.xmm[0], EXPECTED, module.__name__)
            _, machine = run(module, "66440f60c1")
            self.assertEqual(machine.xmm[8], EXPECTED, module.__name__)
            _, machine = run(module, "66410f60c1")
            self.assertEqual(machine.xmm[0], EXPECTED, module.__name__)


if __name__ == "__main__":
    unittest.main()
