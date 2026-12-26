import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import bole_index_writer_115 as bole  # noqa: E402
import book_peer_clear_115 as book  # noqa: E402

VA = 0x1000
MODULES = (bole, book)


class Memory:
    def __init__(self):
        self.data = {}
        self.reads = []

    def read(self, va, n):
        self.reads.append((va, n))
        return int.from_bytes(
            bytes(self.data.get(va + i, 0) for i in range(n)), "little")

    def write(self, va, n, val):
        for i in range(n):
            self.data[va + i] = (val >> (8 * i)) & 0xFF


def decode(mod, code):
    blob = code.ljust(16, b"\x90")
    return mod.decode(lambda va, n: blob[va - VA:va - VA + n], VA)


def run(mod, code, xmm1=0, mem=0):
    row = decode(mod, code)
    emu = mod.Machine.__new__(mod.Machine)
    emu.regs = [0] * 16
    emu.regs[3] = 0x2000  # rbx, memory base
    emu.xmm = [0xAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA] * 16
    emu.xmm[1] = xmm1
    emu.memory = Memory()
    emu.memory.write(0x2000, 16, mem)
    emu.cf = emu.of = emu.zf = emu.sf = emu.pf = True
    emu.step(row)
    return emu, row


class PmovsxTests(unittest.TestCase):
    def test_decode_forms_and_invalid_rejected(self):
        forms = (("660f3820c1", "pmovsxbw"), ("660f382113", "pmovsxbd"),
                 ("660f3822dc", "pmovsxbq"), ("660f3823ee", "pmovsxwd"),
                 ("66410f3824f8", "pmovsxwq"), ("66450f3825ca", "pmovsxdq"),)
        for mod in MODULES:
            for code, op in forms:  # encodings confirmed with gcc/objdump
                row = decode(mod, bytes.fromhex(code))
                self.assertEqual((row.op, row.width), (op, 16))
                self.assertEqual(row.a[0], "x")
            row = decode(mod, bytes.fromhex("660f3820c1"))
            self.assertEqual((row.a, row.b, row.size),
                             (("x", 0), ("x", 1), 5))
            self.assertEqual(decode(mod, bytes.fromhex("660f382113")).b[0],
                             "m")
            # No 66, F2/F3 prefixes, and neighbouring opcodes rejected.
            for bad in ("0f3820c1", "f20f3820c1", "f30f3820c1",
                        "660f3826c1", "660f3836c1"):
                with self.assertRaises(mod.EvidenceError):
                    decode(mod, bytes.fromhex(bad))
            # Sibling CRC32 (F2 0F38 F1) still decodes.
            self.assertEqual(decode(mod, bytes.fromhex("f20f38f1c3")).op,
                             "crc32")

    def test_execute_sign_extend(self):
        for mod in MODULES:
            # pmovsxbw: bytes 80 7f ff 01 ... sign-extend to words.
            emu, _ = run(mod, bytes.fromhex("660f3820c1"),
                         xmm1=0x0102FF7F80)
            self.assertEqual(emu.xmm[0],
                             0x0000000000010002FFFF007FFF80)
            self.assertTrue(emu.cf and emu.of and emu.zf and emu.sf
                            and emu.pf)
            # pmovsxdq: dwords 80000000, 7fffffff sign-extend to qwords.
            emu, _ = run(mod, bytes.fromhex("660f3825c1"),
                         xmm1=0x7FFFFFFF80000000)
            self.assertEqual(emu.xmm[0],
                             0x000000007FFFFFFF_FFFFFFFF80000000)
            # pmovsxwq from xmm1: words 8000, ffff -> qwords.
            emu, _ = run(mod, bytes.fromhex("660f3824c1"),
                         xmm1=0xFFFF8000)
            self.assertEqual(emu.xmm[0],
                             0xFFFFFFFFFFFFFFFF_FFFFFFFFFFFF8000)

    def test_execute_bq_wd_and_memory_source(self):
        for mod in MODULES:
            # pmovsxbq: bytes 80, ff sign-extend to qwords.
            emu, _ = run(mod, bytes.fromhex("660f3822c1"), xmm1=0xFF80)
            self.assertEqual(emu.xmm[0],
                             0xFFFFFFFFFFFFFFFF_FFFFFFFFFFFFFF80)
            # pmovsxwd: words 8000, ffff, 1234, 0001 -> dwords.
            emu, _ = run(mod, bytes.fromhex("660f3823c1"),
                         xmm1=0x00011234FFFF8000)
            self.assertEqual(emu.xmm[0],
                             0x0000000100001234_FFFFFFFF_FFFF8000)
            # Memory source pmovsxbd (%rbx),%xmm2 reads only 4 bytes.
            emu, _ = run(mod, bytes.fromhex("660f382113"), mem=0xFF7F8001)
            self.assertEqual(emu.xmm[2],
                             0xFFFFFFFF0000007F_FFFFFF8000000001)
            self.assertEqual(emu.memory.reads, [(0x2000, 4)])


if __name__ == "__main__":
    unittest.main()
