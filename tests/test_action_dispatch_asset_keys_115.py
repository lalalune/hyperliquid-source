"""RE-010 #3924. SystemSendAsset key selector 0x285c210 and twin: placed rebuild equals the target."""
import importlib.util
import json
from pathlib import Path
import unittest

HERE = Path(__file__).resolve().parents[1] / "research/work-items/RE-010-node115-asset-keys-285c210"
SPEC = importlib.util.spec_from_file_location("asset_keys_115", HERE / "verify.py")
verify = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(verify)


class AssetKeys(unittest.TestCase):
    def test_records_reproduce(self):
        verify.main([])

    def test_committed_values(self):
        record = json.loads((HERE / "records.json").read_text(encoding='utf-8'))
        placed = bytes.fromhex((HERE / "rebuilt.hex").read_text(encoding='utf-8'))
        self.assertEqual(placed, verify.target())
        self.assertEqual(len(placed), 225)
        self.assertTrue(record["rebuilt"]["placed_equal"])
        self.assertFalse(record["control_without_memcpyopt_first"]["placed_equal"])
        self.assertEqual(record["main_rs_sha256"], verify.d.digest((HERE / "main.rs").read_bytes()))

    def test_twin(self):
        twin = bytes.fromhex((HERE / "rebuilt-58c08c0.hex").read_text(encoding='utf-8'))
        self.assertEqual(twin, verify.target(0x58c08c0))
        self.assertNotEqual(twin, verify.target())

    def test_placement_is_checked(self):
        record = json.loads((HERE / "records.json").read_text(encoding='utf-8'))
        body = bytes.fromhex((HERE / "rebuilt.hex").read_text(encoding='utf-8'))
        rel = record["rebuilt"]["relocations"]
        blank = bytearray(body)
        for r in rel:
            blank[r["offset"]:r["offset"] + 4] = bytes(4)
        self.assertEqual(verify.place(bytes(blank), rel), body)
        self.assertNotEqual(verify.place(bytes(blank), rel, 0x58c08c0), body)


if __name__ == "__main__":
    unittest.main()
