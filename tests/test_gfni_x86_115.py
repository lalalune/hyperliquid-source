import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115  # noqa: E402


def window(raw):
    data = bytes(raw) + bytes(16)
    return lambda va, count: data[va:va + count]


def run(raw, xmm0=0, xmm1=0, regs=None):
    machine = x86_115.Machine(None)
    machine.xmm[0] = xmm0
    machine.xmm[1] = xmm1
    for reg, value in (regs or {}).items():
        machine.regs[reg] = value
    machine.step(x86_115.decode(window(raw), 0))
    return machine


class GfniTests(unittest.TestCase):
    def test_gf2p8mulb(self):
        # 66 0f 38 cf c1: gf2p8mulb xmm0, xmm1; 0x57 * 0x83 = 0xc1
        # in GF(2^8) modulo x^8+x^4+x^3+x+1 (the AES field).
        got = run([0x66, 0x0F, 0x38, 0xCF, 0xC1],
                  int.from_bytes(bytes([0x57]) * 16, "little"),
                  int.from_bytes(bytes([0x83]) * 16, "little")).xmm[0]
        self.assertEqual(got, int.from_bytes(bytes([0xC1]) * 16, "little"))

    def test_gf2p8affineqb_identity(self):
        # 66 0f 3a ce c1 0f: identity matrix 0x0102040810204080 in
        # each quadword, imm8 0x0f XORed into every byte.
        matrix = 0x0102040810204080
        got = run([0x66, 0x0F, 0x3A, 0xCE, 0xC1, 0x0F],
                  int.from_bytes(bytes([0xA5]) * 16, "little"),
                  matrix | matrix << 64).xmm[0]
        self.assertEqual(got, int.from_bytes(bytes([0xAA]) * 16, "little"))

    def test_gf2p8affineinvqb_aes_sbox(self):
        # 66 0f 3a cf c1 63 with the AES affine matrix maps the
        # inverse of 0x53 through the S-box transform to 0xed;
        # zero inverts to zero and maps to the constant 0x63.
        matrix = 0xF1E3C78F1F3E7CF8
        data = bytes([0x53, 0x00]) + bytes(14)
        got = run([0x66, 0x0F, 0x3A, 0xCF, 0xC1, 0x63],
                  int.from_bytes(data, "little"),
                  matrix | matrix << 64).xmm[0]
        self.assertEqual(got & 0xFF, 0xED)
        self.assertEqual(got >> 8 & 0xFF, 0x63)


if __name__ == "__main__":
    unittest.main()
