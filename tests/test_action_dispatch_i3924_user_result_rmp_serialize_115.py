"""Checks for RE-010-i3924-user-result-rmp-serialize (replay against node #115; the rebuild is verify.py --build)."""
import hashlib
import importlib.util
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research" / "work-items" / "RE-010-i3924-user-result-rmp-serialize"
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as X  # noqa: E402


class UserResultRmpSerializeTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location("user_result_verify", PACKET / "verify.py")
        cls.mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.mod)
        cls.img = X.load_image()
        cls.recs = json.loads((PACKET / "records.json").read_text())["records"]
        cls.blob = bytes.fromhex((PACKET / "rebuilt.hex").read_text().strip())

    def body(self, rec):
        return self.blob[rec["source_offset"]:rec["source_offset"] + rec["source_length"]]

    def test_manifest(self):
        self.assertEqual({line.split(None, 1)[1].strip().lstrip("*") for line in (PACKET / "MANIFEST.sha256").read_text().splitlines() if line.strip()}, {'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/src/main.rs', 'offline.log', 'README.md', 'rebuilt.hex', 'records.json', 'verify.py', 'withdrawn.json'})
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_replay(self):
        self.assertEqual(len(self.recs), 2)
        self.assertEqual(self.mod.replay(self.img, self.blob, self.recs), 0)
        for rec in self.recs:
            s, e = self.img.fde(rec["start"])
            self.assertEqual((s, e), (rec["start"], rec["end"]))

    def test_corruption_is_rejected(self):
        rec = self.recs[0]
        masked = set()
        for r in rec["relocations"]:
            masked.update(range(r["offset"], r["offset"] + 4))
        i = next(i for i in range(rec["source_length"]) if i not in masked)
        bad = bytearray(self.body(rec))
        bad[i] ^= 1
        _, diff, _ = self.mod.compare(self.img, rec["start"], bytes(bad), rec["relocations"])
        self.assertEqual(diff, [i])
        _, diff, _ = self.mod.compare(self.img, rec["start"] + 16, self.body(rec), rec["relocations"])
        self.assertTrue(diff)

    def test_withdrawn_in_favour_of_identical_abci_windows(self):
        shard = json.loads((ROOT / "research" / "byte-windows" / "action-dispatch-p02.json").read_text())["windows"]
        mine = {w["id"] for w in shard}
        abci = json.loads((ROOT / "research" / "byte-windows" / "fp-abci.json").read_text())["windows"]
        withdrawn = json.loads((PACKET / "withdrawn.json").read_text())
        for rec in self.recs:
            self.assertNotIn(rec["id"], mine)
            self.assertIn(rec["id"], withdrawn[hex(rec["start"])])
            same = [w for w in abci if (w["start"], w["end"]) == (rec["start"], rec["end"])]
            self.assertEqual(len(same), 1)
            orig = same[0]
            while orig["source"]["body_sha256"] != rec["source_body_sha256"] and "prior_candidate" in orig:
                orig = orig["prior_candidate"]
            self.assertEqual(orig["source"]["body_sha256"], rec["source_body_sha256"])


if __name__ == "__main__":
    unittest.main()
