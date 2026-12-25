"""neg/add/sub/logic PF in the action-wire-nonce and staking-membership-request emulators (#115)."""
import importlib.util
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / (name + ".py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class PfFlagsTest(unittest.TestCase):
    def check(self, name):
        mod = load(name)
        m = mod.Machine.__new__(mod.Machine)
        # neg is add_sub(0, a, 0, width, True): PF = even parity of low byte.
        for a, width, want_pf in [(0, 8, True), (1, 8, True), (3, 8, False),
                                  (0x80, 1, False), (0x7F, 1, True),
                                  (1 << 63, 8, True)]:
            m.pf = None
            result = m.add_sub(0, a, 0, width, True)
            self.assertEqual(result, (-a) & mod.MASK[width], (name, a, width))
            self.assertIs(m.pf, want_pf, (name, a, width))
            self.assertIs(m.cf, a != 0)
        # Logic ops (and/or/xor/test via set_logic) also define PF.
        for result, want_pf in [(0, True), (1, False), (3, True), (0xFF, True), (0x100, True)]:
            m.pf = None
            m.set_logic(result, 8)
            self.assertIs(m.pf, want_pf, (name, result))
            self.assertFalse(m.cf)
            self.assertFalse(m.of)

    def test_action_wire_nonce_admission(self):
        self.check("action_wire_nonce_admission_115")

    def test_staking_membership_request(self):
        self.check("staking_membership_request115")


if __name__ == "__main__":
    unittest.main()
