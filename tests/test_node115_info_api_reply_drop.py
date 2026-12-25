import json
import runpy
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-015-node115-info-api-reply-drop"
SHARD = ROOT / "research/byte-windows/fp-info-api-reply-drop.json"


class InfoApiReplyDropTest(unittest.TestCase):
    def test_body_against_target(self):
        check = runpy.run_path(str(PACKET / "check.py"))
        result = check["check"](*check["load"]())
        self.assertEqual(result, {"windows": 1, "bytes": 152, "raw_equal_bytes": 128, "relocations": 7})

    def test_corrupted_records_rejected(self):
        check = runpy.run_path(str(PACKET / "check.py"))
        check["self_test"]()

    def test_shard_matches_record(self):
        doc = json.loads((PACKET / "records.json").read_text())
        windows = json.loads(SHARD.read_text())["windows"]
        self.assertEqual(len(windows), 1)
        w, r = windows[0], doc["records"][0]
        self.assertEqual((w["start"], w["end"]), (0x2DDFA00, 0x2DDFA98))
        self.assertEqual(w["target_body_sha256"], r["target_body_sha256"])
        cand = w.get("prior_candidate", w)
        self.assertEqual(cand["source"]["body_sha256"], r["source_body_sha256"])
        self.assertEqual(w["component"], "info-api")
        self.assertIn("not reconciled", w["label"])


if __name__ == "__main__":
    unittest.main()
