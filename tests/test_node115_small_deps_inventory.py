import importlib.util
from pathlib import Path
import unittest

PACKET = Path(__file__).resolve().parents[1] / "research/work-items/RE-002-node115-small-deps-inventory/inventory.py"


class SmallDepsInventory(unittest.TestCase):
    def test_inventory_follows_from_binary_and_registry(self):
        spec = importlib.util.spec_from_file_location("small_deps_inventory", PACKET)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        inv = mod.verify()
        self.assertEqual(inv["compiler_builtins"]["count"], 18)
        self.assertEqual(inv["compiler_builtins"]["bytes"], 3003)
        self.assertEqual(inv["socket2"]["bytes"], 454)
        self.assertEqual(inv["zstd"]["count"], 487)
        self.assertEqual(inv["zstd"]["bytes"], 877557)


if __name__ == "__main__":
    unittest.main()
