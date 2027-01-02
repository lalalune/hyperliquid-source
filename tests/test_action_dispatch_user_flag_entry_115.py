"""RE-010 #3924. Router-2 user flag handler 0x532fc60: placed rebuild equals the target."""
import importlib.util
import json
from pathlib import Path
import unittest

HERE = Path(__file__).resolve().parents[1] / "research/work-items/RE-010-node115-user-flag-entry-532fc60"
SPEC = importlib.util.spec_from_file_location("user_flag_entry_115", HERE / "verify.py")
verify = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(verify)


class UserFlagEntry(unittest.TestCase):
    def test_records_reproduce(self):
        verify.main([])

    def test_committed_copy(self):
        record = json.loads((HERE / "records.json").read_text(encoding='utf-8'))
        self.assertEqual(len(record["copies"]), 1)
        code = bytes.fromhex((HERE / "532fc60.hex").read_text(encoding='utf-8'))
        self.assertEqual(code, verify.target(0x532fc60))
        self.assertEqual(len(code), 104)
        self.assertEqual(record["main_rs_sha256"], verify.d.digest((HERE / "main.rs").read_bytes()))

    def test_swapped_callees_fail(self):
        record = json.loads((HERE / "records.json").read_text(encoding='utf-8'))
        rel = record["rebuilt"]["relocations"]
        code = bytes.fromhex((HERE / "532fc60.hex").read_text(encoding='utf-8'))
        blank = bytearray(code)
        for r in rel:
            blank[r["offset"]:r["offset"] + 4] = bytes(4)
        self.assertEqual(verify.place(bytes(blank), rel, 0x532fc60), code)
        saved = dict(verify.CALLEES)
        try:
            verify.CALLEES.update(entry=saved["or_default"], or_default=saved["entry"])
            self.assertNotEqual(verify.place(bytes(blank), rel, 0x532fc60), code)
        finally:
            verify.CALLEES.update(saved)


if __name__ == "__main__":
    unittest.main()
