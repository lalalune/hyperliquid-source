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
        n = inv["native_block"]
        self.assertEqual((n["fde_starts"], n["windows"], n["bytes"]), (12328, 12341, 7134497))
        self.assertEqual(n["fde_starts_without_window_start"], [])
        self.assertEqual(len(n["fde_less_windows"]), 13)
        self.assertEqual([r["start"] for r in n["non_padding_gaps"]], ["0x633a4d2"])
        refs = n["data_refs_by_label_crate"]
        closed = sorted(k for k, v in refs.items() if not v["file_backed_uncovered"])
        # Later data windows may close further crates; none of these may open again.
        self.assertLessEqual({"blake3", "blst", "bzip2-sys", "libz-sys", "lz4-sys", "secp256k1-sys", "sha3-asm", "zstd-sys"}, set(closed))
        self.assertEqual(refs["bzip2-sys"]["sentinels"], {"0x987ffc": mod.json.loads(mod.SENTINELS.read_text())["sentinels"]["0x987ffc"]})


if __name__ == "__main__":
    unittest.main()
