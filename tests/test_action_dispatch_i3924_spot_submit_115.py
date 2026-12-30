"""Checks for RE-010-i3924-spot-submit (replay against node #115; the rebuild is verify.py --build)."""
import hashlib
import importlib.util
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research" / "work-items" / "RE-010-i3924-spot-submit"
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as X  # noqa: E402


class SpotSubmitTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location("spot_verify", PACKET / "verify.py")
        cls.mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.mod)
        cls.img = X.load_image()
        cls.recs = json.loads((PACKET / "records.json").read_text())["records"]
        cls.blob = bytes.fromhex((PACKET / "rebuilt.hex").read_text().strip())

    def body(self, rec):
        return self.blob[rec["source_offset"]:rec["source_offset"] + rec["source_length"]]

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-010-i3924-spot-submit/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/ext/Cargo.toml', 'harness/ext/src/lib.rs', 'harness/src/main.rs', 'offline.log', 'rebuilt.hex', 'records.json', 'verify.py'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_replay(self):
        self.assertEqual([r["start"] for r in self.recs], [0x2C00460, 0x54EC710, 0x54ECA90])
        self.assertEqual([r["build_cfg"] for r in self.recs], ["", "", "recording"])
        for rec in self.recs:
            self.assertEqual(self.mod.node_call_targets(self.img, rec["start"], rec["relocations"]), [r["node_target"] for r in rec["relocations"]])
            self.assertIn(0x64E50F8, [r["node_target"] for r in rec["relocations"]])
        self.assertEqual(self.blob[0:893], self.blob[893:1786])
        applies = [[r["node_target"] for r in rec["relocations"] if r["kind"] == 4] for rec in self.recs]
        self.assertEqual(applies, [[0x2BFD360], [0x54E9610], [0x54E6510]])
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
            orig = w
            while isinstance(orig, dict) and orig["source"]["body_sha256"] != rec["source_body_sha256"] and "prior_candidate" in orig:
                orig = orig["prior_candidate"]
            self.assertEqual(orig["source"]["body_sha256"], rec["source_body_sha256"])


if __name__ == "__main__":
    unittest.main()
