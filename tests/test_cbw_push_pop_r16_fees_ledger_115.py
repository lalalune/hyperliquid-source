import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import fees_credit_distribution_115  # noqa: E402
import ledger_maps_115  # noqa: E402
import ledger_push_115  # noqa: E402

MODS = (fees_credit_distribution_115, ledger_maps_115, ledger_push_115)


def _run_code(mod, raw, regs=None):
    code = bytes(raw) + b"\xc3"
    insns = []
    i = 0
    va = 0x1000
    while i < len(code):
        ins = mod.decode_one(code, i, va + i)
        insns.append(ins)
        i += ins.size
    m = mod.Machine(None, insns)
    base = m.arena(0x200)
    sp = base.base + 0x100
    m.regs[4] = sp
    m.store(sp, 8, 0)
    if regs:
        for k, v in regs.items():
            m.regs[k] = v
    m.run(0x1000, limit=32)
    return m, sp


class TestCbwPushPopR16FeesLedger(unittest.TestCase):
    def test_0x98_cbw_cwde_cdqe(self):
        for mod in MODS:
            m, _ = _run_code(mod, b"\x66\x98", {0: 0x1122334455660080})
            self.assertEqual(m.regs[0], 0x112233445566FF80, mod.__name__)
            m2, _ = _run_code(mod, b"\x98", {0: 0x1122334455668001})
            self.assertEqual(m2.regs[0], 0x00000000FFFF8001, mod.__name__)
            m3, _ = _run_code(mod, b"\x48\x98", {0: 0x1122334480000002})
            self.assertEqual(m3.regs[0], 0xFFFFFFFF80000002, mod.__name__)
            m4, _ = _run_code(mod, b"\x66\x48\x98", {0: 0x1122334480000002})
            self.assertEqual(m4.regs[0], 0xFFFFFFFF80000002, mod.__name__)

    def test_push_pop_r16_and_rsp(self):
        for mod in MODS:
            m, _ = _run_code(mod, b"\x66\x50\x66\x59", {0: 0x112233445566BEEF, 1: 0xAAAAAAAAAAAAAAAA})
            self.assertEqual(m.regs[1], 0xAAAAAAAAAAAABEEF, mod.__name__)
            m2, sp0 = _run_code(mod, b"\x66\x50\x48\x89\xe2\x48\x83\xc4\x02", {0: 0x1234})
            self.assertEqual(sp0 - m2.regs[2], 2, mod.__name__)
            self.assertEqual(m2.load(m2.regs[2], 2), 0x1234, mod.__name__)
            m3, sp0 = _run_code(mod, b"\x54\x58")
            self.assertEqual(m3.regs[0], sp0, mod.__name__)
            m4, sp0 = _run_code(mod, b"\x48\x89\xe3\x48\x89\xe2\x48\x83\xea\x10\x52\x5c\x48\x89\xe0\x48\x89\xdc")
            self.assertEqual(m4.regs[0], sp0 - 0x10, mod.__name__)


if __name__ == "__main__":
    unittest.main()
