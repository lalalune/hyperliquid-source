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
        # The Wave 3 search used 6c7957404. Later ledger refreshes
        # classify the registered body, so replay the original input row.
        original = (PACKET / "ledger-input/original.tsv").read_bytes()
        self.assertEqual(census.sha(original), "63f018105046ce065fc6033f02c10415b3c13e9c435034c903cc74a3591a1c49")
        row, = original.decode().splitlines()[1:]
        self.assertEqual(row, "0x14be160\t0x14be627\t1223\t\t1107\tfirst-party:constants")
        start, stop = (int(v, 16) for v in row.split("\t")[:2])
        self.assertEqual((start, stop), (self.rec["start"], self.rec["end"]))
        self.assertEqual(ROOT / self.doc["ledger"], census.LEDGER)
        with census.LEDGER.open() as ledger:
            self.assertFalse(any(line.startswith("0x14be160\t") for line in ledger))

        windows = census.load_registry(ROOT)["windows"]
        owners = [w for w in windows if w["target"] == "node115"
                  and w["start"] < stop and start < w["end"]]
        self.assertEqual(len(owners), 1)
        owner = owners[0]
        self.assertEqual(sum(w["id"] == self.rec["id"] for w in windows), 1)
        self.assertEqual(owner["id"], "node115-fp-serde3r-constants-14be160")
        for key in ("start", "end", "id", "component", "target_body_sha256"):
            self.assertEqual(owner[key], self.rec[key], key)
        source = owner["source"]
        self.assertEqual(ROOT / source["path"], PACKET / "bodies.bin")
        self.assertEqual((source["offset"], source["length"]), (0, stop - start))
        self.assertEqual(source["body_sha256"], census.sha(self.body))
        self.assertEqual(ROOT / owner["relocations"]["path"], PACKET / "records.json")
        self.assertEqual(owner["relocations"]["pointer"], ["records", 0, "relocations"])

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
