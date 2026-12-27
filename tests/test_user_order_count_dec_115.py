import json
import subprocess
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
PACKET = REPO / "research" / "work-items" / "RE-006-node115-user-order-count-dec"
BIN = REPO / "artifacts" / "node" / "115" / "hl-node"
SHARD = "orderbook-user-order-count-dec.json"


class TestUserOrderCountDec115(unittest.TestCase):
    def test_manifest_sha256(self) -> None:
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (PACKET / "MANIFEST.sha256").read_text().splitlines() if line.strip()), ['Cargo.lock', 'Cargo.toml', 'README.md', 'build.sh', 'compare.py', 'comparison.json', 'offline.log', 'rebuilt.bin', 'src/main.rs'])
        res = subprocess.run(["sha256sum", "-c", "MANIFEST.sha256"], cwd=PACKET,
                             capture_output=True, text=True, check=False)
        self.assertEqual(res.returncode, 0, msg=res.stdout + res.stderr)

    @unittest.skipUnless(BIN.exists(), "captured binary not present")
    def test_verify_static(self) -> None:
        res = subprocess.run([sys.executable, "-B", str(PACKET / "compare.py"), "--verify"], cwd=REPO,
                             capture_output=True, text=True, check=False)
        self.assertEqual(res.returncode, 0, msg=res.stdout + res.stderr)
        self.assertEqual(res.stdout.count("unmasked equal True, 0 unmasked bytes differ"), 4, msg=res.stdout)
        self.assertIn(res.stdout, (PACKET / "offline.log").read_text())

    def test_log_records_object_and_control(self) -> None:
        log = (PACKET / "offline.log").read_text()
        self.assertEqual(log.count("equals rebuilt.bin and named relocations: True"), 4)
        self.assertIn("control Outer::note_a1: target 586 B, rebuilt 1021 B, unmasked bytes that differ: sizes differ", log)
        for name, size in (("note_a1", 586), ("note_b0", 583), ("note_a0", 583), ("note_b1", 586)):
            self.assertIn("control Outer::%s: target %d B, rebuilt %d B, unmasked bytes that differ: 12" % (name, size, size), log)

    @unittest.skipUnless(BIN.exists(), "captured binary not present")
    def test_single_bit_corruption_is_refused(self) -> None:
        res = subprocess.run([sys.executable, "-B", str(PACKET / "compare.py"), "--corrupt"], cwd=REPO,
                             capture_output=True, text=True, check=False)
        self.assertEqual(res.returncode, 0, msg=res.stdout + res.stderr)
        self.assertIn("corruption control: %d single-bit flips refused" % (2 * (586 + 583) - 4 * 56), res.stdout)

    def test_registered_windows(self) -> None:
        recs = json.loads((PACKET / "comparison.json").read_text())["records"]
        shard = json.loads((REPO / "research" / "byte-windows" / SHARD).read_text())
        self.assertEqual(len(shard["windows"]), 4)
        for rec, win in zip(recs, shard["windows"]):
            self.assertTrue(rec["unmasked_equal"])
            self.assertNotIn("unmatched", win["label"])
            orig = win
            while isinstance(orig, dict) and orig["source"]["body_sha256"] != rec["source_body_sha256"] and "prior_candidate" in orig:
                orig = orig["prior_candidate"]
            self.assertEqual(orig["source"]["body_sha256"], rec["source_body_sha256"])
            self.assertEqual((win["start"], win["end"], win["target_body_sha256"], win["component"]),
                             (rec["start"], rec["end"], rec["target_body_sha256"], "orderbook"))


if __name__ == "__main__":
    unittest.main()
