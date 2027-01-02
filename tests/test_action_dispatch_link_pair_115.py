"""RE-010 #3924. Router-2 link pair handler 0x58c06e0: placed rebuild equals the target."""
import importlib.util
import json
from pathlib import Path
import unittest

HERE = Path(__file__).resolve().parents[1] / "research/work-items/RE-010-node115-link-pair-58c06e0"
SPEC = importlib.util.spec_from_file_location("link_pair_115", HERE / "verify.py")
verify = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(verify)


class LinkPair(unittest.TestCase):
    def test_records_reproduce(self):
        verify.main([])

    def test_committed_copy(self):
        record = json.loads((HERE / "records.json").read_text(encoding='utf-8'))
        self.assertEqual(len(record["copies"]), 1)
        code = bytes.fromhex((HERE / "58c06e0.hex").read_text(encoding='utf-8'))
        self.assertEqual(code, verify.target(0x58c06e0))
        self.assertEqual(len(code), 232)
        self.assertEqual(record["main_rs_sha256"], verify.d.digest((HERE / "main.rs").read_bytes()))

    def test_wrong_slot_fails(self):
        record = json.loads((HERE / "records.json").read_text(encoding='utf-8'))
        rel = record["rebuilt"]["relocations"]
        code = bytes.fromhex((HERE / "58c06e0.hex").read_text(encoding='utf-8'))
        blank = bytearray(code)
        for r in rel:
            blank[r["offset"]:r["offset"] + 4] = bytes(4)
        blank = bytes(blank)
        self.assertEqual(verify.place(blank, rel, 0x58c06e0, 0x64e7a80), code)
        self.assertNotEqual(verify.place(blank, rel, 0x58c06e0, 0x64e7a88), code)
        self.assertNotEqual(verify.place(blank, rel, 0x58c06e0, 0x64e7a80, 0x5611a30), code)


if __name__ == "__main__":
    unittest.main()
