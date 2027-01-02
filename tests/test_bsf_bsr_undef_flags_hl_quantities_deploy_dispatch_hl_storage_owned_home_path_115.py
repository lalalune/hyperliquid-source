import importlib.util
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))


def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / filename)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class BsfBsrUndefFlagsTests(unittest.TestCase):
    def check(self, name, filename):
        # Only ZF is defined after bsf/bsr; CF/OF/SF/PF/AF are
        # architecturally undefined and must be poisoned to None so
        # condition codes reading them halt instead of using stale
        # values. The ZF codes (4/5) keep working.
        mod = load(name, filename)
        for hexcode, result in (("480fbcc1", 3), ("480fbdc1", 5)):
            # bsf rax, rcx / bsr rax, rcx with rcx = 0b101000
            m = object.__new__(mod.Machine)
            m.regs = [0] * 16
            m.regs[1] = 0b101000
            m.slots = {}
            m.cf = m.of = m.sf = m.zf = m.pf = m.af = True
            code = bytes.fromhex(hexcode)
            m.step(mod.decode(lambda va, n: code + bytes(16), 0x1000))
            self.assertEqual(m.regs[0], result, hexcode)
            self.assertIs(m.zf, False, hexcode)
            self.assertEqual((m.cf, m.of, m.sf, m.pf, m.af),
                             (None, None, None, None, None), hexcode)
            self.assertIs(m.condition(4), False, hexcode)  # je
            self.assertIs(m.condition(5), True, hexcode)  # jne
            for cc in range(16):
                if cc in (4, 5):
                    continue
                with self.assertRaises(mod.Halt, msg=f"{hexcode} cc={cc}"):
                    m.condition(cc)
        # Zero source: ZF is set and the destination is unchanged,
        # the undefined flags are still poisoned.
        for hexcode in ("480fbcc1", "480fbdc1"):
            m = object.__new__(mod.Machine)
            m.regs = [0] * 16
            m.regs[0] = 77
            m.slots = {}
            m.cf = m.of = m.sf = m.zf = m.pf = m.af = False
            code = bytes.fromhex(hexcode)
            m.step(mod.decode(lambda va, n: code + bytes(16), 0x1000))
            self.assertEqual(m.regs[0], 77, hexcode)
            self.assertIs(m.zf, True, hexcode)
            self.assertEqual((m.cf, m.of, m.sf, m.pf, m.af),
                             (None, None, None, None, None), hexcode)
        # A following cmp rax, rax (48 39 c0) redefines the flags.
        m = object.__new__(mod.Machine)
        m.regs = [0] * 16
        m.regs[1] = 0b101000
        m.slots = {}
        m.cf = m.of = m.sf = m.zf = m.pf = m.af = True
        for hexcode in ("480fbcc1", "4839c0"):
            code = bytes.fromhex(hexcode)
            m.step(mod.decode(lambda va, n: code + bytes(16), 0x1000))
        self.assertEqual((m.cf, m.of, m.sf, m.zf, m.pf),
                         (False, False, False, True, True))
        self.assertIsInstance(m.condition(0), bool)

    def test_hl_quantities_deploy_dispatch(self):
        self.check("hl_quantities_deploy_dispatch", "hl_quantities_deploy_dispatch_115.py")

    def test_hl_storage_owned_home_path(self):
        self.check("hl_storage_owned_home_path", "hl_storage_owned_home_path_115.py")


if __name__ == "__main__":
    unittest.main()
