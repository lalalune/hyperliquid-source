import pathlib, sys, unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115


def dec(raw):
    data = bytes(raw) + bytes(16)
    return x86_115.decode(lambda va, count: data[va:va + count], 0)


class VmgexitTests(unittest.TestCase):
    def test_decode(self):
        # VMGEXIT is F3 0F 01 D9 (REP VMMCALL), the SEV-ES GHCB exit.
        row = dec([0xF3, 0x0F, 0x01, 0xD9])
        self.assertEqual((row.op, row.size), ("vmgexit", 4))

    def test_step_halts_untouched(self):
        m = x86_115.Machine(None)
        m.regs[x86_115.RAX] = 0x1122334455667788
        m.cf, m.zf, m.sf, m.of, m.pf = True, False, True, False, True
        with self.assertRaises(x86_115.Halt):
            m.step(dec([0xF3, 0x0F, 0x01, 0xD9]))
        self.assertEqual(m.regs[x86_115.RAX], 0x1122334455667788)
        self.assertEqual((m.cf, m.zf, m.sf, m.of, m.pf),
                         (True, False, True, False, True))

    def test_rex_counted_in_length(self):
        row = dec([0xF3, 0x48, 0x0F, 0x01, 0xD9])
        self.assertEqual((row.op, row.size), ("vmgexit", 5))

    def test_other_forms_rejected(self):
        # Plain 0F 01 D9 is VMMCALL (a different instruction) and the
        # 66/F2-prefixed forms are not VMGEXIT.
        for raw in ([0x0F, 0x01, 0xD9], [0x66, 0x0F, 0x01, 0xD9],
                    [0xF2, 0x0F, 0x01, 0xD9], [0xF3, 0x0F, 0x01, 0xD8]):
            with self.assertRaises(x86_115.EvidenceError):
                dec(raw)


if __name__ == "__main__":
    unittest.main()
