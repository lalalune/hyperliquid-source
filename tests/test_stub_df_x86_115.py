import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import x86_115  # noqa: E402


class StubDirectionFlagTests(unittest.TestCase):
    """Machine.stub() models an external callee: it poisons the
    volatile registers, XMM state and status flags the ABI does
    not preserve, but a hook that sets DF left it set for the
    caller, whose string instructions then ran backwards. The
    ABI requires DF clear on return from a callee."""

    def test_hook_setting_df_does_not_leak_to_caller(self):
        machine = x86_115.Machine(None)
        machine.df = False

        def hook(m):
            m.regs[x86_115.RAX] = 7
            m.df = True

        machine.stub(hook)
        self.assertFalse(machine.df)
        self.assertEqual(machine.regs[x86_115.RAX], 7)

    def test_hook_leaving_df_clear_is_unchanged(self):
        machine = x86_115.Machine(None)
        machine.stub(lambda m: m.regs.__setitem__(x86_115.RAX, 3))
        self.assertFalse(machine.df)
        self.assertEqual(machine.regs[x86_115.RAX], 3)


if __name__ == "__main__":
    unittest.main()
