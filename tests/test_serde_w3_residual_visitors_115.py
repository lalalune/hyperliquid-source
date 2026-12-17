import copy, importlib.util, json, unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-node115-serde-w3-residual-visitors"
spec = importlib.util.spec_from_file_location("serde_w3_residual", PACKET / "census.py")
census = importlib.util.module_from_spec(spec)
spec.loader.exec_module(census)


class SerdeW3ResidualVisitors115(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.doc = census.verify()
        cls.data, cls.secs = census.load_target()
        cls.starts, _ = census.registry()
        cls.blob = (PACKET / "bodies.bin").read_bytes()
        cls.rec = cls.doc["records"][0]
        cls.body = cls.blob[cls.rec["source_offset"]:cls.rec["source_offset"] + cls.rec["bytes"]]

    def test_summary(self):
        self.assertEqual(self.doc["summary"]["windows"], 1)
        self.assertEqual(self.doc["summary"]["bytes"], 1223)
        self.assertEqual(self.rec["start"], 0x14be160)
        self.assertEqual(self.rec["component"], "constants")
        self.assertEqual(self.rec["family"], "EnumFam43")
        self.assertEqual(self.rec["family_size"], 79)
        self.assertEqual(len(self.blob), 1223)

    def test_extent_was_residual_and_is_registered(self):
        rows = (ROOT / self.doc["ledger"]).read_text().splitlines()
        self.assertIn("0x14be160\t0x14be627\t1223\t", "\n".join(rows))
        reg = json.loads((ROOT / "research/byte-windows.json").read_text())
        w = [x for x in reg["windows"] if x["id"] == self.rec["id"]]
        self.assertEqual(len(w), 1)
        self.assertEqual((w[0]["start"], w[0]["end"]), (self.rec["start"], self.rec["end"]))
        self.assertEqual(w[0]["relocations"]["pointer"], ["records", 0, "relocations"])

    def test_call_and_jump_table(self):
        roles = sorted(r["role"] for r in self.rec["relocations"])
        self.assertEqual(roles, ["call", "jump_table"])
        call = [r for r in self.rec["relocations"] if r["role"] == "call"][0]
        self.assertEqual(call["target_va"], 0x14b3080)
        self.assertEqual(call["registered_window"], "node115-rmp-anyinner-14b3080")
        table = [r for r in self.rec["relocations"] if r["role"] == "jump_table"][0]
        self.assertEqual(table["target_va"], 0x463f48)
        self.assertEqual(len(table["entries"]), 79)

    def test_rejects_corrupted_evidence(self):
        rec = copy.deepcopy(self.rec)
        table = [r for r in rec["relocations"] if r["role"] == "jump_table"][0]
        table["entries"][5] += 1
        self.assertEqual(census.check(rec, self.body, self.data, self.secs, self.starts), "table-entry 5")
        rec = copy.deepcopy(self.rec)
        [r for r in rec["relocations"] if r["role"] == "call"][0]["registered_window"] = "other"
        self.assertEqual(census.check(rec, self.body, self.data, self.secs, self.starts), "call")
        call_off = [r for r in rec["relocations"] if r["role"] == "call"][0]["offset"]
        body = bytearray(self.body)
        body[call_off - 2] ^= 1
        rec = copy.deepcopy(self.rec)
        rec["source_body_sha256"] = census.sha(bytes(body))
        self.assertEqual(census.check(rec, bytes(body), self.data, self.secs, self.starts), "compare")

    def test_negative_results_retained(self):
        why = self.doc["rejected"]["0x14be630"]
        self.assertIn("VariantAccess", why)
        self.assertIn("0x14ceae0", why)
        self.assertGreater(len(self.doc["rejected"]), 100)


if __name__ == "__main__":
    unittest.main()
