"""RE-010 #3924. Token-key arm 0x58693a0: placed rebuild equals the target."""
import importlib.util
import json
from pathlib import Path
import unittest

HERE = Path(__file__).resolve().parents[1] / "research/work-items/RE-010-node115-token-keys-58693a0"
SPEC = importlib.util.spec_from_file_location("token_keys_115", HERE / "verify.py")
verify = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(verify)


class TokenKeys(unittest.TestCase):
    def test_records_reproduce(self):
        verify.main([])

    def test_committed_values(self):
        record = json.loads((HERE / "records.json").read_text(encoding='utf-8'))
        placed = bytes.fromhex((HERE / "rebuilt.hex").read_text(encoding='utf-8'))
        self.assertEqual(placed, verify.target())
        self.assertEqual(len(placed), 83)
        self.assertTrue(record["rebuilt"]["placed_equal"])
        self.assertFalse(record["control_without_memcpyopt_first"]["placed_equal"])
        self.assertEqual(record["main_rs_sha256"], verify.d.digest((HERE / "main.rs").read_bytes()))

    def test_twin(self):
        twin = bytes.fromhex((HERE / "rebuilt-283cbf0.hex").read_text(encoding='utf-8'))
        self.assertEqual(twin, verify.target(0x283cbf0))
        self.assertNotEqual(twin, verify.target())

    def test_placement_is_checked(self):
        record = json.loads((HERE / "records.json").read_text(encoding='utf-8'))
        body = bytes.fromhex((HERE / "rebuilt.hex").read_text(encoding='utf-8'))
        rel = record["rebuilt"]["relocations"]
        off = rel[0]["offset"]
        blank = body[:off] + bytes(4) + body[off + 4:]
        self.assertEqual(verify.place(blank, rel), body)
        self.assertNotEqual(blank, verify.target())


if __name__ == "__main__":
    unittest.main()
