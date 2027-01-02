"""RE-010 #3924. Arm 66 reserve_request_weight handlers: placed rebuilds equal the target."""
import importlib.util
import json
from pathlib import Path
import unittest

HERE = Path(__file__).resolve().parents[1] / "research/work-items/RE-010-node115-reserve-weight-handlers"
SPEC = importlib.util.spec_from_file_location("reserve_weight_115", HERE / "verify.py")
verify = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(verify)


class ReserveWeight(unittest.TestCase):
    def test_records_reproduce(self):
        verify.main([])

    def test_committed_copies(self):
        record = json.loads((HERE / "records.json").read_text(encoding='utf-8'))
        self.assertEqual(len(record["copies"]), 3)
        for c in verify.COPIES:
            code = bytes.fromhex((HERE / ("%x.hex" % c["start"])).read_text(encoding='utf-8'))
            self.assertEqual(code, verify.target(c["start"]))
            self.assertEqual(len(code), 153)
        self.assertEqual(record["main_rs_sha256"], verify.d.digest((HERE / "main.rs").read_bytes()))

    def test_wrong_callee_fails(self):
        record = json.loads((HERE / "records.json").read_text(encoding='utf-8'))
        rel = record["rebuilt"]["relocations"]
        first, second = verify.COPIES[0], verify.COPIES[1]
        code = bytes.fromhex((HERE / ("%x.hex" % first["start"])).read_text(encoding='utf-8'))
        off = rel[0]["offset"]
        blank = code[:off] + bytes(4) + code[off + 4:]
        self.assertEqual(verify.place(blank, rel, first["start"], first["callee"]), code)
        self.assertNotEqual(verify.place(blank, rel, first["start"], second["callee"]), code)


if __name__ == "__main__":
    unittest.main()
