"""PAVGB 66 0F E0 in the two dex_registry #115 interpreters.

Both tools run node #115 bodies as original machine code with their own
decode() + Machine.run() interpreters: dex_registry_container_writers_115
runs the asset_to_oi_cap map loops (0x2202220/0x4151980/0x52c5a70), the
sub_deployers sequence loops (0x2205280/0x4177540/0x52b19d0) and their
wrappers (0x2d562f0/0x3c6f250/0x4da9790); dex_registry_entry_stages_115
runs the map entry writer (0x22877f0/0x41bf660/0x5315e20) and its key,
value and end stage writers (0x2296160, 0x2296fa0, 0x22999e0 in copy 1).
Neither decoder had a 0F E0 branch, so PAVGB failed closed.  These tests
drive each tool's decoder and Machine directly.
"""
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import dex_registry_container_writers_115 as container_tool  # noqa: E402
import dex_registry_entry_stages_115 as stages_tool  # noqa: E402

TOOLS = (container_tool, stages_tool)
VA = 0x1000


def packed(*values):
    return sum((v & 0xFF) << (8 * i) for i, v in enumerate(values))


class FakeImage:
    """Byte image with the cache/reloc/read surface decode() and Machine use."""

    def __init__(self, data):
        self.data = data
        self.cache = {}
        self.reloc = {}

    def read(self, va, n):
        return self.data[va:va + n].ljust(n, b"\0")


def machine(tool, code, xmm=None):
    data = bytearray(0x4000)
    data[VA:VA + len(code)] = code
    image = FakeImage(bytes(data))
    m = tool.Machine(image, set(), {}, {}, set())
    if xmm:
        for reg, value in xmm.items():
            m.xmm[reg] = value
    return m


class PavgbTest(unittest.TestCase):
    def test_register_form_rounding_both_tools(self):
        left = packed(0, 0, 255, 255, 10, 100, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10)
        right = packed(0, 1, 255, 0, 11, 101, 2, 2, 3, 4, 5, 6, 7, 8, 9, 11)
        want = packed(*[((a + b + 1) >> 1) for a, b in
                        zip(left.to_bytes(16, "little"),
                            right.to_bytes(16, "little"))])
        for tool in TOOLS:
            m = machine(tool, b"\x66\x0f\xe0\xca\xc3", {1: left, 2: right})
            m.zf = m.cf = m.sf = m.of = m.pf = True
            m.run(VA)  # pavgb xmm1, xmm2; ret
            self.assertEqual(m.xmm[1], want)
            self.assertEqual(m.xmm[2], right)
            self.assertTrue(m.zf and m.cf and m.sf and m.of and m.pf)

    def test_rex_extended_registers(self):
        for tool in TOOLS:
            m = machine(tool, b"\x66\x45\x0f\xe0\xca\xc3",
                        {9: packed(*([10] * 16)), 10: packed(*([21] * 16))})
            m.run(VA)  # pavgb xmm9, xmm10; ret
            self.assertEqual(m.xmm[9], packed(*([16] * 16)))

    def test_memory_source_unaligned(self):
        src = packed(*range(16, 32))
        for tool in TOOLS:
            m = machine(tool, b"\x66\x0f\xe0\x00\xc3",
                        {0: packed(*([0] * 16))})
            m.regs[0] = 0x1000_0001  # unaligned scratch source
            m.poke(0x1000_0001, src.to_bytes(16, "little"))
            m.run(VA)  # pavgb xmm0, [rax]; ret
            self.assertEqual(m.xmm[0], packed(*[(v + 1) >> 1
                                                 for v in range(16, 32)]))

    def test_sib_and_rip_relative_decode(self):
        for tool in TOOLS:
            data = bytearray(0x4000)
            data[VA:VA + 5] = b"\x66\x0f\xe0\x04\x48"  # pavgb xmm0, [rax+rcx*2]
            ins = tool.decode(FakeImage(bytes(data)), VA)
            self.assertEqual((ins.mn, ins.a, ins.b, ins.length),
                             ("pavgb", ("x", 0), ("m", 0, 1, 2, 0, False), 5))
            data[VA:VA + 8] = b"\x66\x0f\xe0\x05\x10\x00\x00\x00"
            ins = tool.decode(FakeImage(bytes(data)), VA)
            self.assertEqual(ins.b[0], "m")
            self.assertEqual(ins.length, 8)

    def test_unprefixed_and_f3_forms_fail_closed(self):
        for tool in TOOLS:
            for code in (b"\x0f\xe0\xca\xc3", b"\xf3\x0f\xe0\xca\xc3",
                         b"\xf3\x66\x0f\xe0\xca\xc3"):
                m = machine(tool, code, {1: 0, 2: 0})
                with self.assertRaises(tool.Reject):
                    m.run(VA)


if __name__ == "__main__":
    unittest.main()
