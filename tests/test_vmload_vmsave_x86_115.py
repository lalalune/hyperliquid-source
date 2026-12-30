import pathlib, sys, unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115


def dec(raw):
    data = bytes(raw) + bytes(16)
    return x86_115.decode(lambda va, count: data[va:va + count], 0)


class VmloadVmsaveTests(unittest.TestCase):
    def test_decode(self):
        # VMLOAD/VMSAVE are 0F 01 DA/DB (AMD SVM), VMCB in RAX.
        for raw, name in (([0x0F, 0x01, 0xDA], "vmload"),
                          ([0x0F, 0x01, 0xDB], "vmsave")):
            row = dec(raw)
            self.assertEqual((row.op, row.size, row.width), (name, 3, 8))

    def test_ignored_prefix_counts_toward_length(self):
        row = dec([0xF3, 0x0F, 0x01, 0xDA])
        self.assertEqual((row.op, row.size), ("vmload", 4))

    def test_step_halts_untouched(self):
        m = x86_115.Machine(None)
        m.regs[x86_115.RAX] = 0x1122334455667788
        m.cf, m.zf = True, False
        with self.assertRaises(x86_115.Halt):
            m.step(dec([0x0F, 0x01, 0xDA]))
        self.assertEqual(m.regs[x86_115.RAX], 0x1122334455667788)
        self.assertEqual((m.cf, m.zf), (True, False))

    def test_other_forms_rejected(self):
        # 0F 01 D9 is VMMCALL and 0F 01 DC is STGI, different
        # SVM instructions not decoded as VMLOAD/VMSAVE here.
        for raw in ([0x0F, 0x01, 0xD9], [0x0F, 0x01, 0xDC]):
            with self.assertRaises(x86_115.EvidenceError):
                dec(raw)


if __name__ == "__main__":
    unittest.main()
