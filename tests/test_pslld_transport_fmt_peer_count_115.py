"""PSLLD (66 0F F2) in the transport fmt-template and peer-count interpreters (#115)."""
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import transport_fmt_template_115 as fmt  # noqa: E402
import transport_peer_count_115 as peer  # noqa: E402

LANES = 1 | (0x80000000 << 32) | (0x12345678 << 64) | (0xFFFFFFFF << 96)
SHIFT4 = 0x10 | (0 << 32) | (0x23456780 << 64) | (0xFFFFFFF0 << 96)


def run_fmt(code, xmm1=LANES, xmm2=4, xmm9=LANES, xmm10=4, rax=None, mem=None):
    insn = fmt.Decoder(code, 0x1000).decode(0)
    m = fmt.Machine([insn], None, {})
    m.xmm[1], m.xmm[2], m.xmm[9], m.xmm[10] = xmm1, xmm2, xmm9, xmm10
    m.cf = m.zf = m.sf = m.of = m.pf = True
    if rax is not None:
        m.setreg(0, rax)
    if mem is not None:
        m.store(fmt.eng.RAM_BASE, 16, mem)
    m.pc = 0x1000
    m.code[0x1000][0](m.code[0x1000][1])
    return m


def run_peer(code, xmm1=LANES, xmm2=4, xmm9=LANES, xmm10=4, rax=None, mem=None):
    insn = peer.decode(code, 0x1000, 0x1000)
    m = peer.Machine(None, None)
    m.fresh()
    m.xmm[1], m.xmm[2], m.xmm[9], m.xmm[10] = xmm1, xmm2, xmm9, xmm10
    m.f = dict(c=1, z=1, s=1, o=1, p=1)
    if rax is not None:
        m.regs[0] = rax
        m.mem.map(rax & ~0xFFF, 0x2000)
        if mem is not None:
            m.mem.put(rax, mem, 16)
    m.step(insn)
    return m


class Pslld(unittest.TestCase):
    def both(self, code, **kw):
        return run_fmt(code, **kw), run_peer(code, **kw)

    def test_register_counts_and_flags(self):
        for count, want in [(0, LANES), (4, SHIFT4), (31, 0x80000000 | (0x80000000 << 96)),
                            (32, 0), (1 << 63, 0), ((1 << 64) - 1, 0)]:
            a, b = self.both(bytes.fromhex("660ff2ca"), xmm2=count | (0xDEAD << 64))
            self.assertEqual(a.xmm[1], want)
            self.assertEqual(b.xmm[1], want)
            self.assertTrue(a.cf and a.zf and a.sf and a.of and a.pf)
            self.assertEqual(b.f, dict(c=1, z=1, s=1, o=1, p=1))

    def test_self_source_count_captured_first(self):
        # xmm1 low qword is 4, so pslld xmm1, xmm1 shifts by 4.
        value = 4 | (1 << 64) | (1 << 96)
        want = 0x40 | (0x10 << 64) | (0x10 << 96)
        a, b = self.both(bytes.fromhex("660ff2c9"), xmm1=value)
        self.assertEqual((a.xmm[1], b.xmm[1]), (want, want))

    def test_rex_dest_and_source(self):
        a, b = self.both(bytes.fromhex("66450ff2ca"))  # pslld xmm9, xmm10
        self.assertEqual((a.xmm[9], b.xmm[9]), (SHIFT4, SHIFT4))

    def test_memory_source_aligned(self):
        a = run_fmt(bytes.fromhex("660ff208"), rax=fmt.eng.RAM_BASE, mem=4)
        b = run_peer(bytes.fromhex("660ff208"), rax=0x200000, mem=4)
        self.assertEqual((a.xmm[1], b.xmm[1]), (SHIFT4, SHIFT4))

    def test_memory_source_unaligned_refused(self):
        with self.assertRaises(Exception):
            run_fmt(bytes.fromhex("660ff208"), rax=fmt.eng.RAM_BASE + 1, mem=4)
        with self.assertRaises(Exception):
            run_peer(bytes.fromhex("660ff208"), rax=0x200001, mem=4)

    def test_mmx_and_rep_forms_refused(self):
        for code in ("0ff2ca", "f2660ff2ca", "f3660ff2ca"):
            with self.assertRaises(Exception):
                fmt.Decoder(bytes.fromhex(code), 0x1000).decode(0)
            with self.assertRaises(Exception):
                peer.decode(bytes.fromhex(code), 0x1000, 0x1000)


if __name__ == "__main__":
    unittest.main()
