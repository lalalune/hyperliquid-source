import pathlib, struct, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115

def decode(data):
    return x86_115.decode(lambda va, n: data + bytes(16), 0x1000)

def run_op(data, left, right):
    machine = x86_115.Machine(None)
    machine.xmm[0] = left
    machine.xmm[1] = right
    machine.step(decode(data))
    return machine.xmm[0]


def block(hex_bytes):
    return int.from_bytes(bytes.fromhex(hex_bytes), "little")

# FIPS-197 Appendix B round 1: state after the initial AddRoundKey,
# round key 1, and the state at the start of round 2.
STATE = "193de3bea0f4e22b9ac68d2ae9f84808"
KEY1 = "a0fafe1788542cb123a339392a6c7605"
ROUND2 = "a49c7ff2689f352b6b5bea43026a5049"
SHIFTED = "d4bf5d30e0b452aeb84111f11e2798e5"
MIXED = "046681e5e0cb199a48f8d37a2806264c"

class AesTests(unittest.TestCase):
    """66 0F 38 DB-DF (AESIMC/AESENC/AESENCLAST/AESDEC/AESDECLAST)
    were undecodable; only CRC32/MOVBE decode in the 0F 38 map."""

    def test_aesenc_fips_round(self):
        self.assertEqual(run_op(bytes([0x66, 0x0F, 0x38, 0xDC, 0xC1]), block(STATE), block(KEY1)), block(ROUND2))

    def test_aesenclast_skips_mixcolumns(self):
        want = block(SHIFTED) ^ block(KEY1)
        self.assertEqual(run_op(bytes([0x66, 0x0F, 0x38, 0xDD, 0xC1]), block(STATE), block(KEY1)), want)

    def test_aesdec_inverts_aesenc(self):
        # AESDEC order is InvShiftRows, InvSubBytes, InvMixColumns,
        # AddRoundKey: SHIFTED inverts to STATE, then InvMixColumns
        # (precomputed independently) and the key XOR apply last.
        want = block("083c004d0290616e1cafe6ae968195d3") ^ block(KEY1)
        self.assertEqual(run_op(bytes([0x66, 0x0F, 0x38, 0xDE, 0xC1]), block(SHIFTED), block(KEY1)), want)

    def test_aesdeclast_inverts_aesenclast(self):
        # AESDECLAST is InvShiftRows/InvSubBytes/AddRoundKey, so it
        # undoes AESENCLAST only for the pre-AddRoundKey state:
        # feeding SHIFTED (SubBytes+ShiftRows of STATE) with a zero
        # key must return STATE.
        self.assertEqual(run_op(bytes([0x66, 0x0F, 0x38, 0xDF, 0xC1]), block(SHIFTED), 0), block(STATE))

    def test_aesimc_inverts_mixcolumns(self):
        self.assertEqual(run_op(bytes([0x66, 0x0F, 0x38, 0xDB, 0xC1]), 0, block(MIXED)), block(SHIFTED))

if __name__ == "__main__":
    unittest.main()
