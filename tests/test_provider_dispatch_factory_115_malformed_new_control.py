import importlib.util
import pathlib
import sys
import unittest


def _load():
    tools = pathlib.Path(__file__).resolve().parents[1] / "tools"
    if str(tools) not in sys.path:
        sys.path.insert(0, str(tools))
    spec = importlib.util.spec_from_file_location(
        "provider_dispatch_factory_115", tools / "provider_dispatch_factory_115.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class StoreCipherTest(unittest.TestCase):
    def test_malformed_new_control_refused_before_swap(self):
        m = _load()
        holder = m.Holder()
        original = holder.cipher
        with self.assertRaises(ValueError):
            holder.store_cipher(m.SharedPtr("ptr", "not-a-control"))
        self.assertIs(holder.cipher, original)
        holder.store_cipher(m.SharedPtr())
        self.assertIsNone(holder.cipher.ptr)

    def test_valid_store_and_release_unchanged(self):
        m = _load()
        control = m.ControlBlock(use_count=1, weak_count=1)
        holder = m.Holder()
        holder.store_cipher(m.SharedPtr("ptr", control))
        holder.store_cipher(m.SharedPtr())
        self.assertTrue(control.destroyed)
        self.assertIsNone(holder.cipher.ptr)


if __name__ == "__main__":
    unittest.main()
