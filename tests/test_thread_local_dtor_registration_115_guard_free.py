"""GuardObject.free callback guard for tools/thread_local_dtor_registration_115.py."""
import importlib.util
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def load():
    spec = importlib.util.spec_from_file_location(
        "thread_local_dtor_registration_115",
        ROOT / "tools" / "thread_local_dtor_registration_115.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class GuardFreeTests(unittest.TestCase):
    def test_malformed_callback_refuses_before_mutation(self):
        m = load()
        for setup in (
                lambda g: setattr(g, "callback", 123),
                lambda g: setattr(g, "callback", "x"),
                lambda g: delattr(g, "callback"),
                lambda g: (setattr(g, "callback", lambda: None),
                           setattr(g, "callback_calls", "nope")),
                lambda g: (setattr(g, "callback", lambda: None),
                           delattr(g, "callback_calls"))):
            g = m.GuardObject(1)
            g.string_first_byte = 0x41
            setup(g)
            with self.assertRaises(ValueError):
                g.free()
            self.assertEqual(g.string_first_byte, 0x41)
            self.assertEqual(g.second, 1)
        fired = []
        g = m.GuardObject(1)
        g.string_first_byte = 0x41
        g.callback = lambda: fired.append(True)
        g.free()
        self.assertEqual(fired, [True])
        self.assertEqual((g.string_first_byte, g.second), (0, 0))
        g = m.GuardObject(1)
        del g.callback_calls  # unread on the no-callback arm
        g.free()
        self.assertEqual(g.second, 0)


if __name__ == "__main__":
    unittest.main()
