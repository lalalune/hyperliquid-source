"""Replay of RE-001-i3917-l1-tracker-signed-check (0x3f0ed80)."""
import hashlib
import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-i3917-l1-tracker-signed-check"


class TrackerSignedCheck(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location("tracker_signed_check_115", PACKET / "verify.py")
        cls.mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.mod)
        cls.doc = json.loads((PACKET / "records.json").read_text())

    def test_replay(self):
        self.mod.main([])

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-i3917-l1-tracker-signed-check/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['Cargo.lock', 'Cargo.toml', 'README.md', 'bodies.bin', 'offline.log', 'probe.rs', 'records.json', 'verify.py'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, rel = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), digest, rel)

    def test_record(self):
        r = self.doc["records"][0]
        self.assertEqual((r["start"], r["end"], r["component"]), (0x3F0ED80, 0x3F0F2E0, "l1-shared"))
        c = r["comparison"]
        self.assertEqual((c["bytes"], c["raw_equal_bytes"], c["equal_non_relocation_bytes"]), (1376, 1362, 1360))
        self.assertEqual(sorted(x["observed_destination"] for x in r["relocations"]),
                         ["0x4555910", "0x4555910", "0x64dfb50", "0x64dfb50"])
        self.assertEqual((r["flips_rejected"], r["omissions_rejected"], r["redirects_rejected"]), (1376, 4, 4))

    def test_registered(self):
        rows = self.mod.rows_for_registry(self.doc)
        shard = json.loads((ROOT / "research/byte-windows/bridge-p01.json").read_text())
        ids = dict((w["id"], w) for w in shard["windows"])
        for row in rows:
            w = ids[row["id"]]
            orig = w
            while isinstance(orig, dict) and orig != row and "prior_candidate" in orig:
                orig = orig["prior_candidate"]
            self.assertEqual((w["start"], w["end"], w["target_body_sha256"]),
                             (row["start"], row["end"], row["target_body_sha256"]))
            self.assertEqual(orig, row)


if __name__ == "__main__":
    unittest.main()
