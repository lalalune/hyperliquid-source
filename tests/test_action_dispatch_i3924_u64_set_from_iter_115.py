"""Checks for RE-010-i3924-u64-set-from-iter (replay against node #115; the rebuild is verify.py --build)."""
import hashlib
import importlib.util
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research" / "work-items" / "RE-010-i3924-u64-set-from-iter"
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as X  # noqa: E402


class U64SetFromIterTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location("u64set_verify", PACKET / "verify.py")
        cls.mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.mod)
        cls.img = X.load_image()
        cls.recs = json.loads((PACKET / "records.json").read_text())["records"]
        cls.blob = bytes.fromhex((PACKET / "rebuilt.hex").read_text().strip())

    def body(self, rec):
        return self.blob[rec["source_offset"]:rec["source_offset"] + rec["source_length"]]

    def test_manifest(self):
        self.assertEqual({line.split(None, 1)[1].strip().lstrip("*") for line in (PACKET / "MANIFEST.sha256").read_text().splitlines() if line.strip()}, {'offline.log', 'README.md', 'rebuilt.hex', 'records.json', 'sets.rs', 'sorts.rs', 'verify.py'})
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_replay(self):
        self.assertEqual([r["start"] for r in self.recs], [0x53497F0, 0x5347B00])
        for rec in self.recs:
            self.assertEqual(self.mod.node_call_targets(self.img, rec["start"], rec["relocations"]), [r["node_target"] for r in rec["relocations"]])
        self.assertIn(0x5B302C0, [r["node_target"] for r in self.recs[0]["relocations"]])
        self.assertIn(0x5B30620, [r["node_target"] for r in self.recs[1]["relocations"]])
        self.assertEqual(self.body(self.recs[0]), self.body(self.recs[1]))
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

    def test_registered_once(self):
        shard = json.loads((ROOT / "research" / "byte-windows" / "action-dispatch-p02.json").read_text())["windows"]
        ids = {w["id"]: w for w in shard}
        for rec in self.recs:
            w = ids[rec["id"]]
            self.assertEqual((w["start"], w["end"], w["component"], w.get("dependency")), (rec["start"], rec["end"], rec["component"], rec.get("dependency")))
            cur = w
            while cur["source"]["body_sha256"] != rec["source_body_sha256"] and "prior_candidate" in cur:
                cur = cur["prior_candidate"]
            self.assertEqual(cur["source"]["body_sha256"], rec["source_body_sha256"])


if __name__ == "__main__":
    unittest.main()
