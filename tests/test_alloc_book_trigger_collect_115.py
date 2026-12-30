"""Checks for RE-001-node115-alloc-book-trigger-collect (replay against node #115; the rebuild is verify.py --build)."""
import hashlib
import importlib.util
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research" / "work-items" / "RE-001-node115-alloc-book-trigger-collect"
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as X  # noqa: E402
from byte_progress import load_registry  # noqa: E402


class BookTriggerCollectTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location("booktriggercollect_verify", PACKET / "verify.py")
        cls.mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.mod)
        cls.img = X.load_image()
        cls.recs = json.loads((PACKET / "records.json").read_text())["records"]
        cls.blob = bytes.fromhex((PACKET / "rebuilt.hex").read_text().strip())

    def body(self, rec):
        return self.blob[rec["source_offset"]:rec["source_offset"] + rec["source_length"]]

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-node115-alloc-book-trigger-collect/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/l1/Cargo.toml', 'harness/l1/src/lib.rs', 'harness/src/lib.rs', 'offline.log', 'rebuilt.hex', 'records.json', 'register.py', 'verify.py'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_replay(self):
        self.assertEqual([r["start"] for r in self.recs], [0x5B7ECE0, 0x5B931C0, 0x2319400])
        for rec in self.recs:
            self.assertEqual(self.mod.node_call_targets(self.img, rec["start"], rec["relocations"]), [r["node_target"] for r in rec["relocations"]])
            self.assertTrue(self.mod.check_caller(self.img, rec["start"], []))
        self.assertIn(0x5B1C180, [r["node_target"] for r in self.recs[0]["relocations"]])
        self.assertIn(0x5B1C290, [r["node_target"] for r in self.recs[1]["relocations"]])
        self.assertEqual([r["codegen_units"] for r in self.recs], [16, 16, 3])
        self.assertEqual(len(self.mod.check_caller(self.img, 0x2319400, [])), 2)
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
        shard = json.loads((ROOT / "research" / "byte-windows" / "dep-rust-alloc-book-trigger-collect.json").read_text())["windows"]
        ids = {w["id"]: w for w in shard}
        live = {w["id"] for w in load_registry(ROOT)["windows"]}
        for rec in self.recs:
            if rec["start"] in (0x5B7ECE0, 0x5B931C0):
                self.assertNotIn(rec["id"], ids)
                self.assertIn("node115-l1map-wrap-collect-%x" % rec["start"], live)
                continue
            self.assertIn(rec["id"], live)
            w = ids[rec["id"]]
            self.assertEqual((w["start"], w["end"], w["component"], w.get("dependency")), (rec["start"], rec["end"], rec["component"], rec.get("dependency")))
            orig = w
            while isinstance(orig, dict) and orig["source"]["body_sha256"] != rec["source_body_sha256"] and "prior_candidate" in orig:
                orig = orig["prior_candidate"]
            self.assertEqual(orig["source"]["body_sha256"], rec["source_body_sha256"])


if __name__ == "__main__":
    unittest.main()
