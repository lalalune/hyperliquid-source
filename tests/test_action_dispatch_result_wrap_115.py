"""RE-010 #3924. Arm 20/24 result-wrap handlers: placed rebuilds equal the target."""
import importlib.util
import json
from pathlib import Path
import unittest

HERE = Path(__file__).resolve().parents[1] / "research/work-items/RE-010-node115-result-wrap-handlers"
SPEC = importlib.util.spec_from_file_location("result_wrap_115", HERE / "verify.py")
verify = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(verify)


class ResultWrap(unittest.TestCase):
    def test_records_reproduce(self):
        verify.main([])

    def test_committed_copies(self):
        record = json.loads((HERE / "records.json").read_text(encoding='utf-8'))
        self.assertEqual(sorted(record["groups"]), ["validator_l1_update_reference_oracle", "vote_global"])
        for g in verify.GROUPS.values():
            for c in g["copies"]:
                code = bytes.fromhex((HERE / ("%x.hex" % c["start"])).read_text(encoding='utf-8'))
                self.assertEqual(code, verify.target(c["start"], g["size"]))
        self.assertEqual(record["main_rs_sha256"], verify.d.digest((HERE / "main.rs").read_bytes()))

    def test_wrong_callee_fails(self):
        record = json.loads((HERE / "records.json").read_text(encoding='utf-8'))
        g = verify.GROUPS["vote_global"]
        rel = record["groups"]["vote_global"]["rebuilt"]["relocations"]
        first, second = g["copies"][:2]
        code = bytes.fromhex((HERE / ("%x.hex" % first["start"])).read_text(encoding='utf-8'))
        blank = bytearray(code)
        for r in rel:
            blank[r["offset"]:r["offset"] + 4] = bytes(4)
        self.assertEqual(verify.place(bytes(blank), rel, first["start"], first["callees"], g["callees"]), code)
        self.assertNotEqual(verify.place(bytes(blank), rel, first["start"], second["callees"], g["callees"]), code)


if __name__ == "__main__":
    unittest.main()
