import pathlib, sys, unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115


def dec(raw):
    data = bytes(raw) + bytes(16)
    return x86_115.decode(lambda va, count: data[va:va + count], 0)


class VmlaunchVmresumeVmxoffTests(unittest.TestCase):
    def test_decode(self):
        # VMLAUNCH/VMRESUME/VMXOFF are 0F 01 C2/C3/C4 (VMX).
        for raw, name in (([0x0F, 0x01, 0xC2], "vmlaunch"),
                          ([0x0F, 0x01, 0xC3], "vmresume"),
                          ([0x0F, 0x01, 0xC4], "vmxoff")):
            row = dec(raw)
            self.assertEqual((row.op, row.size, row.width), (name, 3, 8))

    def test_ignored_prefix_counts_toward_length(self):
        row = dec([0xF3, 0x0F, 0x01, 0xC2])
        self.assertEqual((row.op, row.size), ("vmlaunch", 4))

    def test_step_halts_untouched(self):
        m = x86_115.Machine(None)
        m.regs[x86_115.RAX] = 0x1122334455667788
        m.cf, m.zf = True, False
        with self.assertRaises(x86_115.Halt):
            m.step(dec([0x0F, 0x01, 0xC2]))
        self.assertEqual(m.regs[x86_115.RAX], 0x1122334455667788)
        self.assertEqual((m.cf, m.zf), (True, False))

    def test_other_forms_rejected(self):
        # 0F 01 C1 is VMCALL and 0F 01 C5 is PCONFIG, different
        # instructions not decoded as VMX launch/resume/off here.
        for raw in ([0x0F, 0x01, 0xC1], [0x0F, 0x01, 0xC5]):
            with self.assertRaises(x86_115.EvidenceError):
                dec(raw)


if __name__ == "__main__":
    unittest.main()
