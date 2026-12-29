import pathlib
import struct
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


def singles(*values):
    return sum(struct.unpack("<I", struct.pack("<f", value))[0] << (32 * index)
               for index, value in enumerate(values))


def doubles(*values):
    return sum(struct.unpack("<Q", struct.pack("<d", value))[0] << (64 * index)
               for index, value in enumerate(values))


ROUND_KEYS = [
    0xF0E0D0C0B0A09080706050403020100,
    0xFE76ABD6F178A6DAFA72AFD2FD74AAD6,
    0xFEB3306800C59BBEF1BD3D640BCF92B6,
    0x41BF6904BF0C596CBFC9C2D24E74FFB6,
    0xFD8D05FDBC326CF9033E3595BCF7F747,
    0xAA22F6AD57AFF350EB9D9FA9E8A3AA3C,
    0x6B1FA30AC13D55A79692A6F77D0F395E,
    0x26C0A94E4DDF0A448CE25FE31A70F914,
    0xD27ABFAEF4BA16E0B9651CA435874347,
    0x4E972CBE9CED9310685785F0D1329954,
    0xC5302B4D8BA707F3174A94E37F1D1113,
]
# FIPS-197 AES-128 example: key 000102..0f, plaintext 00112233..ff,
# ciphertext 69c4e0d8 6a7b0430 d8cdb780 70b4c55a (little-endian here).
PLAINTEXT = 0xFFEEDDCCBBAA99887766554433221100
CIPHERTEXT = 0x5AC5B47080B7CDD830047B6AD8E0C469


def step(machine, raw):
    machine.step(x86_115.decode(window(raw), 0))


class AesTests(unittest.TestCase):
    def test_aes128_encrypt_rounds(self):
        machine = x86_115.Machine(None)
        machine.xmm[0] = PLAINTEXT ^ ROUND_KEYS[0]
        for key in ROUND_KEYS[1:10]:
            machine.xmm[1] = key
            step(machine, [0x66, 0x0F, 0x38, 0xDC, 0xC1])  # aesenc
        machine.xmm[1] = ROUND_KEYS[10]
        step(machine, [0x66, 0x0F, 0x38, 0xDD, 0xC1])  # aesenclast
        self.assertEqual(machine.xmm[0], CIPHERTEXT)

    def test_aes128_decrypt_rounds_with_aesimc(self):
        machine = x86_115.Machine(None)
        machine.xmm[0] = CIPHERTEXT ^ ROUND_KEYS[10]
        for key in reversed(ROUND_KEYS[1:10]):
            machine.xmm[1] = key
            step(machine, [0x66, 0x0F, 0x38, 0xDB, 0xD1])  # aesimc xmm2, xmm1
            step(machine, [0x66, 0x0F, 0x38, 0xDE, 0xC2])  # aesdec xmm0, xmm2
        machine.xmm[1] = ROUND_KEYS[0]
        step(machine, [0x66, 0x0F, 0x38, 0xDF, 0xC1])  # aesdeclast
        self.assertEqual(machine.xmm[0], PLAINTEXT)

    def test_aeskeygenassist(self):
        # 66 0f 3a df c1 01: aeskeygenassist xmm0, xmm1, 1
        # src dwords 1 and 3 are 00 01 02 03; S-box gives 63 7c 77 7b,
        # the rotated form xors the round constant into the low byte.
        src = 0x03020100 << 32 | 0x03020100 << 96
        got = run([0x66, 0x0F, 0x3A, 0xDF, 0xC1, 0x01], 0, src).xmm[0]
        want = (0x7B777C63 | 0x637B777D << 32
                | 0x7B777C63 << 64 | 0x637B777D << 96)
        self.assertEqual(got, want)


if __name__ == "__main__":
    unittest.main()
