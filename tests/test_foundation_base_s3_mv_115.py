"""RE-015 (issue 3909): node 115 base shell s3 mv 0x154a8a0, the earlier candidate with 14 differing bytes.

The registered window now uses RE-015-node115-base-s3-mv-result-retry."""
import hashlib
import importlib.util
import json
import unittest
from pathlib import Path

from replaced_rows import packet_rows

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-015-node115-base-s3-mv"
SPEC = importlib.util.spec_from_file_location("re015_base_s3_mv_verify", PACKET / "verify.py")
verify = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(verify)


class BaseS3MvTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rec = json.loads((PACKET / "records.json").read_text())

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-015-node115-base-s3-mv/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'build.sh', 'functions.json', 'harness/backend.rs', 'harness/base.rs', 'harness/bound.rs', 'harness/deps/Cargo.lock', 'harness/deps/Cargo.toml', 'harness/deps/src/lib.rs', 'harness/driver.rs', 'harness/src/cadence.rs', 'harness/src/curl.rs', 'harness/src/shell.rs', 'harness/src/sleep_retry.rs', 'offline.log', 'ours.bin', 'ours.json', 'records.json', 'verify.py'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            want, rel = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), want, rel)

    def test_records_reproduce(self):
        self.assertEqual(verify.analyze(), self.rec)

    def test_s3_mv_differs_only_in_four_stores(self):
        f = self.rec["functions"][0]
        self.assertEqual((f["start"], f["end"], f["size"], f["raw_equal_bytes"], f["relocation_qualified"]),
                         ("0x154a8a0", "0x154a9f7", 343, 283, False))
        self.assertEqual(len(f["relocations"]), 12)
        self.assertEqual(f["non_relocation_difference_offsets"],
                         [222, 224, 225, 226, 227, 228, 229, 232, 234, 235, 236, 237, 238, 239])

    def test_curl_control_stays_qualified(self):
        c = self.rec["functions"][1]
        self.assertEqual((c["start"], c["size"], c["relocation_qualified"]), ("0x1535d50", 256, True))

    def test_registered_once_from_the_exact_rebuild(self):
        f = self.rec["functions"][0]
        rows = [w for p in sorted((ROOT / "research/byte-windows").glob("*.json"))
                for w in json.loads(p.read_text())["windows"] if w["start"] == int(f["start"], 16)]
        self.assertEqual(len(rows), 1)
        w, = rows
        self.assertEqual((w["end"], w["component"], w["target_body_sha256"]), (int(f["end"], 16), "foundation", f["node_sha256"]))
        self.assertNotIn("unmatched", w["label"])
        w, = packet_rows(ROOT, rows, "RE-015-node115-base-s3-mv-result-retry")
        self.assertNotEqual(w["source"]["body_sha256"], f["ours_sha256"])
        self.assertTrue(w["source"]["path"].startswith("research/work-items/RE-015-node115-base-s3-mv-result-retry/"))


if __name__ == "__main__":
    unittest.main()
