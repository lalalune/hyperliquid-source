import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import oi_price_gate_115  # noqa: E402
import open_order_threshold_115  # noqa: E402

MODULES = (oi_price_gate_115, open_order_threshold_115)
# words w0..w7 = 0x1000..0x8000; dwords signs: -, +, -, +
SRC = 0x80007000600050004000300020001000
MASK_SRC = 0x7FFFFFFF8000000000000001FFFFFFFF


def decode(module, hex_bytes):
    data = bytes.fromhex(hex_bytes) + b"\x00" * 8
    if module is oi_price_gate_115:
        return module.decode(lambda va, count: data[:count], 0)
    return module.decode_one(data, 0, 0)


def run(module, hex_bytes, xmm1):
    row = decode(module, hex_bytes)
    machine = module.Machine.__new__(module.Machine)
    machine.regs = [0xDEADBEEF00000000] * 16
    machine.cf = machine.zf = machine.sf = True
    machine.of = machine.pf = True
    if module is oi_price_gate_115:
        machine.xmm = [0] * 16
        machine.xmm[1] = xmm1
        machine.memory = None
        machine.step(row)
        return row, machine.xmm[0], machine.regs[0], machine
    machine.xmm = [[0, 0] for _ in range(16)]
    machine.xmm[1] = [xmm1 & ((1 << 64) - 1), xmm1 >> 64]
    machine.do_sse(row)
    return row, machine.xmm[0][0] | machine.xmm[0][1] << 64, machine.regs[0], machine


class PshufhwMovmskpsTests(unittest.TestCase):
    def test_decode_and_reject_invalid_forms(self):
        cases = {"f30f70c11b": "pshufhw",   # pshufhw xmm0, xmm1, 0x1b
                 "f3440f70c11b": "pshufhw",  # REX.R: xmm8
                 "f3410f70c11b": "pshufhw",  # REX.B: xmm9
                 "f30f70011b": "pshufhw",   # pshufhw xmm0, [rcx], 0x1b
                 "0f50c1": "movmskps",      # movmskps eax, xmm1
                 "440f50c1": "movmskps",    # REX.R: r8d
                 "410f50c1": "movmskps"}    # REX.B: xmm9
        for module in MODULES:
            for hex_bytes, op in cases.items():
                self.assertEqual(decode(module, hex_bytes).op, op,
                                 (module.__name__, hex_bytes))
            # Bare 0F 70 is MMX PSHUFW; F2/F3 0F 50 are not MOVMSKPS;
            # MOVMSKPS takes no memory source.
            for hex_bytes in ("0f70c11b", "f20f50c1", "f30f50c1",
                              "0f5001"):
                with self.assertRaises(module.EvidenceError,
                                       msg=(module.__name__, hex_bytes)):
                    decode(module, hex_bytes)
            # Neighbouring forms still decode.
            for hex_bytes, op in (("660f70c11b", "pshufd"),
                                  ("f20f70c11b", "pshuflw"),
                                  ("660fd7c1", "pmovmskb")):
                self.assertEqual(decode(module, hex_bytes).op, op,
                                 (module.__name__, hex_bytes))
        self.assertEqual(decode(oi_price_gate_115, "660f50c1").op,
                         "movmskpd")

    def test_pshufhw_shuffles_high_words_only(self):
        # imm 0x1b selects high words (3,2,1,0) -> w7,w6,w5,w4;
        # low 64 bits (w3..w0) pass through unchanged.
        for module in MODULES:
            row, xmm0, _, machine = run(module, "f30f70c11b", SRC)
            self.assertEqual(xmm0, 0x50006000700080004000300020001000,
                             module.__name__)
            self.assertTrue(machine.cf and machine.zf and machine.sf
                            and machine.of and machine.pf)
            # imm 0x00 broadcasts w4 across the high half.
            _, xmm0, _, _ = run(module, "f30f70c100", SRC)
            self.assertEqual(xmm0, 0x50005000500050004000300020001000,
                             module.__name__)

    def test_movmskps_collects_dword_sign_bits(self):
        for module in MODULES:
            row, _, eax, machine = run(module, "0f50c1", MASK_SRC)
            # signs -,+,-,+ -> bits 0 and 2; 32-bit write zero-extends.
            self.assertEqual(eax, 0b0101, module.__name__)
            self.assertTrue(machine.cf and machine.zf and machine.sf
                            and machine.of and machine.pf)
            _, _, eax, _ = run(module, "0f50c1", (1 << 128) - 1)
            self.assertEqual(eax, 0b1111, module.__name__)
            _, _, eax, _ = run(module, "0f50c1", 0)
            self.assertEqual(eax, 0, module.__name__)


if __name__ == "__main__":
    unittest.main()
