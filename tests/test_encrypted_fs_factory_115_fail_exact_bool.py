import importlib.util
import pathlib
import sys
import unittest


def _load():
    tools = pathlib.Path(__file__).resolve().parents[1] / "tools"
    if str(tools) not in sys.path:
        sys.path.insert(0, str(tools))
    spec = importlib.util.spec_from_file_location(
        "encrypted_fs_factory_115", tools / "encrypted_fs_factory_115.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class FailExactBoolTest(unittest.TestCase):
    def test_non_bool_fail_refuses(self):
        m = _load()
        for fail in ("false", 1, 0, None, []):
            slot = m.OutSlot()
            with self.subTest(fail=fail):
                with self.assertRaises(ValueError):
                    m.create_registered_encrypted_fs(
                        slot, [""], fail=fail)
                self.assertIsNone(slot.current)

    def test_bool_fail_control(self):
        m = _load()
        slot = m.OutSlot()
        obj = m.create_registered_encrypted_fs(slot, [""], fail=False)
        self.assertIs(slot.current, obj)
        error = [""]
        self.assertIsNone(m.create_registered_encrypted_fs(
            m.OutSlot(), error, fail=True))
        self.assertEqual(error, ["Status(error)"])


if __name__ == "__main__":
    unittest.main()
