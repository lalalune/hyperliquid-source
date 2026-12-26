import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import action_timed_router_115 as router  # noqa: E402
import consensus_round_floor_115 as consensus  # noqa: E402

VA = 0x1000
MODULES = (consensus, router)


class Memory:
    def __init__(self):
        self.data = {}

    def read(self, va, n):
        return int.from_bytes(
            bytes(self.data.get(va + i, 0) for i in range(n)), "little")

    def bytes_at(self, va, n):
        return bytes(self.data.get(va + i, 0) for i in range(n))

    def write(self, va, n, val):
        for i in range(n):
            self.data[va + i] = (val >> (8 * i)) & 0xFF


def decode(mod, code):
    blob = code.ljust(16, b"\x90")
    return mod.decode(lambda va, n: blob[va - VA:va - VA + n], VA)


def lanes(values, size):
    return sum((v & ((1 << (8 * size)) - 1)) << (8 * size * i)
               for i, v in enumerate(values))


def run(mod, code, xmm0=0, xmm1=0, rcx=0, mem=None):
    row = decode(mod, code)
    emu = mod.Machine.__new__(mod.Machine)
    emu.regs = [0] * 16
    emu.regs[1] = rcx
    emu.xmm = [0] * 16
    emu.xmm[0] = xmm0
    emu.xmm[1] = xmm1
    emu.memory = Memory()
    for va, val in (mem or {}).items():
        emu.memory.write(va, 16, val)
    emu.cf = emu.zf = emu.sf = emu.of = emu.pf = emu.af = True
    emu.step(row)
    return emu, row


class PmuludqTests(unittest.TestCase):
    def test_decode_forms_and_bare_mmx_rejected(self):
        # 66 0f f4 c1 pmuludq xmm0,xmm1 / 66 0f f4 01 pmuludq xmm0,[rcx]
        for mod in MODULES:
            for code, op in ((bytes.fromhex("660ff4c1"), "pmuludq"),
                             (bytes.fromhex("660ff401"), "pmuludq")):
                row = decode(mod, code)
                self.assertEqual(row.op, op)
                self.assertEqual(row.size, 4)
                self.assertEqual(row.a, ("x", 0))
            # Bare 0f f4 is the MMX form, not SSE2: still refused.
            for code in (bytes.fromhex("0ff4c1"),):
                with self.assertRaises(mod.EvidenceError):
                    decode(mod, code)
            # Sibling SSE2 forms keep decoding.
            self.assertEqual(decode(mod, bytes.fromhex("660f63c1")).op,
                             "packsswb")
            self.assertEqual(decode(mod, bytes.fromhex("660f74c1")).op,
                             "pcmpeqb")

    def test_pmuludq_unsigned_low_dwords(self):
        # Only the low unsigned dword of each qword lane multiplies;
        # the high dwords are ignored.
        left = (0xDEADBEEF << 32) | 0xFFFFFFFF | \
            ((0x12345678 << 32 | 3) << 64)
        right = (0xCAFEBABE << 32) | 0xFFFFFFFF | \
            ((0x9ABCDEF0 << 32 | 0x10000000) << 64)
        expect = (0xFFFFFFFF * 0xFFFFFFFF) | ((3 * 0x10000000) << 64)
        for mod in MODULES:
            emu, _ = run(mod, bytes.fromhex("660ff4c1"),
                         xmm0=left, xmm1=right)
            self.assertEqual(emu.xmm[0], expect)
            self.assertEqual(emu.xmm[1], right)
            self.assertTrue(emu.cf and emu.zf and emu.sf
                            and emu.of and emu.pf and emu.af)

    def test_memory_source(self):
        left = (0xFFFFFFFF << 32) | 7 | ((9 << 32 | 11) << 64)
        right = (0xEEEEEEEE << 32) | 6 | ((8 << 32 | 13) << 64)
        expect = (7 * 6) | ((11 * 13) << 64)
        for mod in MODULES:
            emu, _ = run(mod, bytes.fromhex("660ff401"), xmm0=left,
                         rcx=0x2000, mem={0x2000: right})
            self.assertEqual(emu.xmm[0], expect)

if __name__ == "__main__":
    unittest.main()
