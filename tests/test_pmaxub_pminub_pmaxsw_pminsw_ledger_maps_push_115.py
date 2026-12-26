#!/usr/bin/env python3
"""PMAXUB/PMINUB/PMAXSW/PMINSW (66 0F DE/DA/EE/EA) in two #115 ledger tools.

Both interpreters decode packed siblings PMOVMSKB/PSHUFD/PCMPEQB, but
these packed max/min ops fell through to "unlisted opcode".  Byte forms
compare unsigned, word forms signed; EFLAGS untouched; bare/F2/F3 not SSE.
"""
import importlib.util, pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / (name + ".py"))
    m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m); return m
MODULES = [load("ledger_maps_115"), load("ledger_push_115")]
DST = bytes([0, 255, 128, 127, 10, 200, 60, 61, 255, 0, 90, 91, 1, 254, 33, 34])
SRC = bytes([1, 254, 127, 128, 10, 199, 61, 60, 0, 255, 91, 90, 2, 253, 34, 33])
def run(module, code, src=SRC, mem=False):
    insn = module.decode_one(code + b"\x90" * 16, 0, 0x1000)
    m = module.Machine(None, [insn])
    m.xmm[1] = [int.from_bytes(DST[:8], "little"), int.from_bytes(DST[8:], "little")]
    m.xmm[2] = [int.from_bytes(src[:8], "little"), int.from_bytes(src[8:], "little")]
    m.cf = m.zf = m.sf = True; m.of = m.pf = False
    if mem:
        arena = m.arena(64, strict=False); m.regs[0] = arena.base
        for i in range(0, 16, 8):
            m.store(arena.base + i, 8, int.from_bytes(src[i:i+8], "little"))
    m.do_sse(insn); return m
def xb(m, idx=1):
    return m.xmm[idx][0].to_bytes(8, "little") + m.xmm[idx][1].to_bytes(8, "little")
class PmaxPminTest(unittest.TestCase):
    def test_sibling_pmovmskb_runs(self):
        for mod in MODULES:
            self.assertEqual(run(mod, bytes([0x66,0x0F,0xD7,0xC2])).regs[0],
                             sum(1 << i for i in range(16) if SRC[i] & 0x80))
    def test_byte_unsigned(self):
        for mod in MODULES:
            m = run(mod, bytes([0x66,0x0F,0xDE,0xCA]))  # pmaxub xmm1,xmm2
            self.assertEqual(xb(m), bytes(max(a,b) for a,b in zip(DST,SRC)))
            self.assertEqual((m.cf,m.zf,m.sf,m.of,m.pf),(True,True,True,False,False))
            m = run(mod, bytes([0x66,0x0F,0xDA,0xCA]))  # pminub
            self.assertEqual(xb(m), bytes(min(a,b) for a,b in zip(DST,SRC)))
    def test_word_signed(self):
        # lanes: -32768,32767,-1,0,12345,-12345,256,-256 vs opposites-ish
        d = [-32768,32767,-1,0,12345,-12345,256,-256]
        s = [32767,-32768,0,-1,-12345,12345,-256,256]
        db = b"".join((x & 0xffff).to_bytes(2,"little") for x in d)
        sb = b"".join((x & 0xffff).to_bytes(2,"little") for x in s)
        global DST
        old = DST; DST = db
        try:
            for mod in MODULES:
                m = run(mod, bytes([0x66,0x0F,0xEE,0xCA]), src=sb)  # pmaxsw
                self.assertEqual(xb(m), b"".join((max(a,b)&0xffff).to_bytes(2,"little") for a,b in zip(d,s)))
                m = run(mod, bytes([0x66,0x0F,0xEA,0xCA]), src=sb)  # pminsw
                self.assertEqual(xb(m), b"".join((min(a,b)&0xffff).to_bytes(2,"little") for a,b in zip(d,s)))
        finally:
            DST = old
    def test_memory_and_rex_r(self):
        for mod in MODULES:
            m = run(mod, bytes([0x66,0x0F,0xDE,0x08]), mem=True)  # pmaxub xmm1,[rax]
            self.assertEqual(xb(m), bytes(max(a,b) for a,b in zip(DST,SRC)))
            m = run(mod, bytes([0x66,0x44,0x0F,0xDA,0xCA]))  # pminub xmm9,xmm2 (dst zero)
            self.assertEqual(xb(m,9), bytes(16)); self.assertEqual(xb(m), DST)
    def test_unaligned_mem_refused(self):
        for mod in MODULES:
            with self.assertRaises(Exception):
                run(mod, bytes([0x66,0x0F,0xDE,0x48,0x01]), mem=True)
    def test_non_sse_prefixes_refused(self):
        for mod in MODULES:
            for op in (0xDE,0xDA,0xEE,0xEA):
                for pre in (b"", b"\xf2", b"\xf3"):
                    with self.assertRaises(Exception):
                        run(mod, pre + bytes([0x0F,op,0xCA]))
if __name__ == "__main__":
    unittest.main()
