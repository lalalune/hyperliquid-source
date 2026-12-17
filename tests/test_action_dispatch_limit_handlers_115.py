"""RE-010 #3924. Arm 34/42 limit handlers: placed rebuilds equal the target."""
import importlib.util
import json
from pathlib import Path
import unittest

HERE = Path(__file__).resolve().parents[1] / "research/work-items/RE-010-node115-limit-handlers"
SPEC = importlib.util.spec_from_file_location("limit_handlers_115", HERE / "verify.py")
verify = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(verify)


class LimitHandlers(unittest.TestCase):
    def test_records_reproduce(self):
        verify.main([])

    def test_committed_copies(self):
        record = json.loads((HERE / "records.json").read_text())
        self.assertEqual(sorted(record["groups"]), ["token_delegate", "vault_distribute"])
        for g in verify.GROUPS.values():
            for c in g["copies"]:
                code = bytes.fromhex((HERE / ("%x.hex" % c["start"])).read_text())
                self.assertEqual(code, verify.target(c["start"], g["size"]))
        self.assertEqual(record["main_rs_sha256"], verify.d.digest((HERE / "main.rs").read_bytes()))

    def test_wrong_callee_fails(self):
        record = json.loads((HERE / "records.json").read_text())
        g = verify.GROUPS["vault_distribute"]
        rel = record["groups"]["vault_distribute"]["rebuilt"]["relocations"]
        first, second = g["copies"][0], g["copies"][1]
        code = bytes.fromhex((HERE / ("%x.hex" % first["start"])).read_text())
        off = rel[0]["offset"]
        blank = code[:off] + bytes(4) + code[off + 4:]
        self.assertEqual(verify.place(blank, rel, first["start"], first["callee"], g["callee_fn"]), code)
        self.assertNotEqual(verify.place(blank, rel, first["start"], second["callee"], g["callee_fn"]), code)


if __name__ == "__main__":
    unittest.main()
