import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import fees_credit_distribution_115 as fees  # noqa: E402
import funding_rate115 as fund  # noqa: E402

D = int.from_bytes(bytes((i * 17 + 3) & 0xFF for i in range(16)), "little")
S = int.from_bytes(bytes((i * 29 + 7) & 0xFF for i in range(16)), "little")
# Native AES-NI results for dst=D, src=S (gcc -maes intrinsics).
EXPECTED = {
    "aesimc": 0x45B8ECD5BC42F58760A6397BD8BBDA85,
    "aesenc": 0x7BED5B2E70FE73485C9D62FDC2F858AD,
    "aesenclast": 0x14647AE99C16EDD2D71446DB29D44E7C,
    "aesdec": 0x7FCF60974C7342C964D50CC54D1B912B,
    "aesdeclast": 0x9E799C3C2CEB5221889E036DE35984D2,
    "aeskeygenassist": 0xFBF45E8FF45ECDFB21B5D504B5D54621,
}
CODES = {"aesimc": "660f38dbca", "aesenc": "660f38dcca",
         "aesenclast": "660f38ddca", "aesdec": "660f38deca",
         "aesdeclast": "660f38dfca", "aeskeygenassist": "660f3adfca42"}
MASK64 = (1 << 64) - 1


class Image:
    def relative(self):
        return {}


def run_fees(code, dst=1, src=2, mem_off=None):
    ins = fees.decode_one(code + bytes(16), 0, 0x1000)
    m = fees.Machine(None, [ins])
    m.xmm[dst] = [D & MASK64, D >> 64]
    if src != dst:
        m.xmm[src] = [S & MASK64, S >> 64]
    m.cf = m.zf = m.sf = m.of = m.pf = True
    if mem_off is not None:
        arena = m.arena(64, strict=False)
        m.regs[0] = arena.base + mem_off
        m.store(arena.base + mem_off, 8, S & MASK64)
        m.store(arena.base + mem_off + 8, 8, S >> 64)
    m.do_sse(ins)
    return ins.op, ins.size, m.xmm[dst][0] | m.xmm[dst][1] << 64, \
        (m.cf, m.zf, m.sf, m.of, m.pf)


def run_fund(code, dst=1, src=2, mem_off=None):
    row = fund.decode(lambda va, n: (code + bytes(16))[:n], 0x1000)
    m = fund.Machine(Image())
    m.xmm[dst] = D
    if src != dst:
        m.xmm[src] = S
    m.cf = m.zf = m.sf = m.of = m.pf = True
    if mem_off is not None:
        m.regs[0] = fund.HEAP_BASE + mem_off
        m.memory.write(fund.HEAP_BASE + mem_off, 16, S)
    nxt = m.step(row)
    return row.op, nxt - 0x1000, m.xmm[dst], (m.cf, m.zf, m.sf, m.of, m.pf)


RUNNERS = (run_fees, run_fund)


class AesNiTest(unittest.TestCase):
    def test_register_forms(self):
        for run in RUNNERS:
            for op, hx in CODES.items():
                with self.subTest(run=run.__name__, op=op):
                    got_op, size, out, flags = run(bytes.fromhex(hx))
                    self.assertEqual(got_op, op)
                    self.assertEqual(size, 6 if op == "aeskeygenassist" else 5)
                    self.assertEqual(out, EXPECTED[op])
                    self.assertEqual(flags, (True,) * 5)

    def test_memory_and_misaligned(self):
        for run in RUNNERS:
            for off in (0, 1):
                with self.subTest(run=run.__name__, off=off):
                    got_op, size, out, _ = run(bytes.fromhex("660f38dc08"),
                                               mem_off=off)
                    self.assertEqual((got_op, size, out),
                                     ("aesenc", 5, EXPECTED["aesenc"]))

    def test_dest_equals_src(self):
        for run in RUNNERS:
            with self.subTest(run=run.__name__):
                _, _, out, _ = run(bytes.fromhex("660f38dcc9"), dst=1, src=1)
                self.assertEqual(out, 0xC3813B82887AE32CF441A2C1AA9C68A9)

    def test_rex_r(self):
        # 66 44 0f 38 dc ca: aesenc xmm9, xmm2
        for run in RUNNERS:
            with self.subTest(run=run.__name__):
                got_op, size, out, _ = run(bytes.fromhex("66440f38dcca"), dst=9)
                self.assertEqual((got_op, size, out),
                                 ("aesenc", 6, EXPECTED["aesenc"]))

    def test_prefix_rejected(self):
        for run in RUNNERS:
            for hx in ("0f38dcca", "f20f38dcca", "f30f38dcca",
                       "66f20f38dcca", "660f38d0ca", "660f3adcca42"):
                with self.subTest(run=run.__name__, hx=hx):
                    with self.assertRaises(Exception):
                        run(bytes.fromhex(hx))

    def test_sibling_punpckldq(self):
        for run in RUNNERS:
            with self.subTest(run=run.__name__):
                got_op, size, out, _ = run(bytes.fromhex("660f62ca"))
                self.assertEqual((got_op, size), ("punpckldq", 4))
                self.assertEqual(out, 0xD2B5987B7A6958475E41240736251403)


if __name__ == "__main__":
    unittest.main()
