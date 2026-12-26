import struct, sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import asset_decimal_scale_115 as asset
import node_env_args_115 as node
import bole_rate115 as cpu

CODE = 0x100000
def pack(*vals):
    r = 0
    for i, v in enumerate(vals):
        bits = v if isinstance(v, int) else struct.unpack("<I", struct.pack("<f", v))[0]
        r |= bits << (32 * i)
    return r
class Img:
    blob = bytes(0x10000)
    def offset(self, va): return va - CODE
def run(mod, code, dst, src, regs=None, mem=None):
    row = mod.decode(lambda va, n: (code + b"\x90" * 16)[:n], CODE)
    m = mod.Machine(Img())
    m.xmm[1] = dst; m.xmm[0] = src; m.xmm[9] = src
    m.cf = m.zf = True
    for r, v in (regs or {}).items(): m.regs[r] = v
    if mem:
        for addr, val in mem.items(): m.memory.write(addr, 16, val)
    nxt = m.step(row)
    return m, row, nxt

class Minps(unittest.TestCase):
    def both(self, fn):
        for mod in (asset, node): fn(mod)
    def test_reg_lanes_nan_signed_zero(self):
        def check(mod):
            dst = pack(1.5, -2.0, float("nan"), 0.0)
            src = pack(2.5, -3.0, 4.0, -0.0)
            m, row, nxt = run(mod, bytes.fromhex("0f5dc8"), dst, src)
            self.assertEqual(row.op, "minps"); self.assertEqual(nxt, CODE + 3)
            self.assertEqual(m.xmm[1], pack(1.5, -3.0, 4.0, -0.0))
            self.assertEqual(m.xmm[0], src)  # source untouched
            self.assertTrue(m.cf and m.zf)   # EFLAGS untouched
        self.both(check)
    def test_rex_r(self):
        def check(mod):
            # rex.R: minps xmm9, xmm0
            m, row, _ = run(mod, bytes.fromhex("440f5dc8"), pack(9.0, 9.0, 9.0, 9.0), pack(1.0, 2.0, 3.0, 4.0))
            self.assertEqual(m.xmm[9], pack(1.0, 2.0, 3.0, 4.0))
        self.both(check)
    def test_mem_aligned_sib(self):
        def check(mod):
            # minps xmm1, [rax+rcx*2]  rax=cpu.HEAP_BASE rcx=0x100
            code = bytes.fromhex("0f5d0c48")
            m, row, _ = run(mod, code, pack(5.0, 5.0, 5.0, 5.0), 0,
                            regs={0: cpu.HEAP_BASE, 1: 0x100},
                            mem={cpu.HEAP_BASE+0x200: pack(1.0, 6.0, 3.0, 8.0)})
            self.assertEqual(m.xmm[1], pack(1.0, 5.0, 3.0, 5.0))
        self.both(check)
    def test_mem_unaligned_rejected(self):
        def check(mod):
            code = bytes.fromhex("0f5d08")  # minps xmm1, [rax]
            with self.assertRaises(cpu.Halt):
                run(mod, code, 0, 0, regs={0: cpu.HEAP_BASE+8}, mem={cpu.HEAP_BASE+8: pack(1.0,1.0,1.0,1.0)})
        self.both(check)
    def test_rip_relative(self):
        def check(mod):
            code = bytes.fromhex("0f5d0d00000000")  # minps xmm1, [rip+0]
            m, row, _ = run(mod, code, pack(5.0,5.0,5.0,5.0), 0,
                            mem={CODE + 7: pack(1.0, 2.0, 3.0, 4.0)})
            # CODE+7 is unaligned -> must fault, proving EA computed
            self.fail("expected Halt")
        for mod in (asset, node):
            with self.assertRaises(cpu.Halt): check(mod)
    def test_snan_source_quieted(self):
        def check(mod):
            snan = 0x7FA00000  # SNaN, quiet bit clear
            dst = pack(1.5, 1.5, 1.5, 1.5)
            src = pack(snan, 0xFFA00000, 2.5, float("nan"))
            m, row, _ = run(mod, bytes.fromhex("0f5dc8"), dst, src)
            self.assertEqual(m.xmm[1], pack(0x7FE00000, 0xFFE00000, 1.5, float("nan")))
        self.both(check)
    def test_shared_decoder_not_mutated(self):
        # Importing both tools must not teach the shared decoder minps:
        # other users of bole_rate115 have no minps step arm.
        with self.assertRaises(cpu.EvidenceError):
            cpu.decode(lambda va, n: (bytes.fromhex("0f5dc8") + b"\x90"*16)[:n], CODE)
        for mod in (asset, node):
            row = mod.decode(lambda va, n: (bytes.fromhex("0f5dc8") + b"\x90"*16)[:n], CODE)
            self.assertEqual(row.op, "minps")
    def test_prefixed_forms_not_minps(self):
        # 66 0F 5D (MINPD) fails closed in shared decoder; F2/F3 decode as minsd/minss
        with self.assertRaises(cpu.EvidenceError):
            cpu.decode(lambda va, n: (bytes.fromhex("660f5dc8") + b"\x90"*16)[:n], CODE)
        for hexs, op in (("f20f5dc8", "minsd"), ("f30f5dc8", "minss")):
            row = cpu.decode(lambda va, n, h=hexs: (bytes.fromhex(h) + b"\x90"*16)[:n], CODE)
            self.assertEqual(row.op, op)
if __name__ == "__main__":
    unittest.main()
