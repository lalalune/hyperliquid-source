import pathlib
import struct
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115  # noqa: E402

HEAP = 0x600000000


def window(raw):
    data = bytes(raw) + bytes(16)
    return lambda va, count: data[va:va + count]


def run(raw, xmm0=0, xmm1=0, xmm2=0, xmm3=0, regs=None, mem=None):
    machine = x86_115.Machine(None)
    machine.xmm[0] = xmm0
    machine.xmm[1] = xmm1
    machine.xmm[2] = xmm2
    machine.xmm[3] = xmm3
    for reg, value in (regs or {}).items():
        machine.regs[reg] = value
    if mem is not None:
        machine.regs[0] = HEAP
        machine.memory.write(HEAP, 16, mem)
    machine.step(x86_115.decode(window(raw), 0))
    return machine


def lanes(size, *values):
    return sum((value & ((1 << (8 * size)) - 1)) << (8 * size * index)
               for index, value in enumerate(values))


def f32(value):
    return struct.unpack("<I", struct.pack("<f", value))[0]


def f64(value):
    return struct.unpack("<Q", struct.pack("<d", value))[0]



ROUND_KEYS = [
    0xF0E0D0C0B0A09080706050403020100, 0xFE76ABD6F178A6DAFA72AFD2FD74AAD6,
    0xFEB3306800C59BBEF1BD3D640BCF92B6, 0x41BF6904BF0C596CBFC9C2D24E74FFB6,
    0xFD8D05FDBC326CF9033E3595BCF7F747, 0xAA22F6AD57AFF350EB9D9FA9E8A3AA3C,
    0x6B1FA30AC13D55A79692A6F77D0F395E, 0x26C0A94E4DDF0A448CE25FE31A70F914,
    0xD27ABFAEF4BA16E0B9651CA435874347, 0x4E972CBE9CED9310685785F0D1329954,
    0xC5302B4D8BA707F3174A94E37F1D1113]
PLAINTEXT = 0xFFEEDDCCBBAA99887766554433221100
CIPHERTEXT = 0x5AC5B47080B7CDD830047B6AD8E0C469


def step(machine, raw):
    machine.step(x86_115.decode(window(raw), 0))


class VexaesTests(unittest.TestCase):
    def test_vaes128_encrypt_rounds(self):
        machine = x86_115.Machine(None)
        machine.xmm[1] = PLAINTEXT ^ ROUND_KEYS[0]
        for key in ROUND_KEYS[1:10]:
            machine.xmm[2] = key
            step(machine, [0xC4, 0xE2, 0x71, 0xDC, 0xC2])  # vaesenc xmm0, xmm1, xmm2
            machine.xmm[1] = machine.xmm[0]
        machine.xmm[2] = ROUND_KEYS[10]
        step(machine, [0xC4, 0xE2, 0x71, 0xDD, 0xC2])  # vaesenclast
        self.assertEqual(machine.xmm[0], CIPHERTEXT)

    def test_vaes128_decrypt_and_keygenassist(self):
        machine = x86_115.Machine(None)
        machine.xmm[1] = CIPHERTEXT ^ ROUND_KEYS[10]
        for key in reversed(ROUND_KEYS[1:10]):
            machine.xmm[2] = key
            step(machine, [0xC4, 0xE2, 0x79, 0xDB, 0xDA])  # vaesimc xmm3, xmm2
            step(machine, [0xC4, 0xE2, 0x71, 0xDE, 0xC3])  # vaesdec xmm0, xmm1, xmm3
            machine.xmm[1] = machine.xmm[0]
        machine.xmm[2] = ROUND_KEYS[0]
        step(machine, [0xC4, 0xE2, 0x71, 0xDF, 0xC2])  # vaesdeclast
        self.assertEqual(machine.xmm[0], PLAINTEXT)
        src = 0x03020100 << 32 | 0x03020100 << 96
        got = run([0xC4, 0xE3, 0x79, 0xDF, 0xC1, 0x01], xmm1=src).xmm[0]
        self.assertEqual(got, 0x7B777C63 | 0x637B777D << 32
                         | 0x7B777C63 << 64 | 0x637B777D << 96)


if __name__ == "__main__":
    unittest.main()
