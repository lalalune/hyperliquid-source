"""RE-010 #3924. Router-2 name length handler 0x5342d80: placed rebuild equals the target."""
import importlib.util
import json
from pathlib import Path
import unittest

HERE = Path(__file__).resolve().parents[1] / "research/work-items/RE-010-node115-name-length-5342d80"
SPEC = importlib.util.spec_from_file_location("name_length_115", HERE / "verify.py")
verify = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(verify)


class NameLength(unittest.TestCase):
    def test_records_reproduce(self):
        verify.main([])

    def test_committed_copy(self):
        record = json.loads((HERE / "records.json").read_text(encoding='utf-8'))
        self.assertEqual(len(record["copies"]), 1)
        code = bytes.fromhex((HERE / "5342d80.hex").read_text(encoding='utf-8'))
        self.assertEqual(code, verify.target(0x5342d80))
        self.assertEqual(len(code), 173)
        self.assertEqual(record["main_rs_sha256"], verify.d.digest((HERE / "main.rs").read_bytes()))

    def test_wrong_slot_fails(self):
        record = json.loads((HERE / "records.json").read_text(encoding='utf-8'))
        rel = record["rebuilt"]["relocations"]
        code = bytes.fromhex((HERE / "5342d80.hex").read_text(encoding='utf-8'))
        off = rel[0]["offset"]
        blank = code[:off] + bytes(4) + code[off + 4:]
        self.assertEqual(verify.place(blank, rel, 0x5342d80, 0x64e6a38), code)
        self.assertNotEqual(verify.place(blank, rel, 0x5342d80, 0x64e6a40), code)


if __name__ == "__main__":
    unittest.main()
