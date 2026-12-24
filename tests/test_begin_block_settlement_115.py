"""Node #115 settlement 0x44770f0 inside begin_block (RE-008-node115-begin-block-settlement)."""
import hashlib
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-008-node115-begin-block-settlement"


class SettlementTest(unittest.TestCase):
    def test_manifest(self):
        out = subprocess.run(["sha256sum", "-c", "MANIFEST.sha256"], cwd=PKT, capture_output=True, text=True)
        self.assertEqual(out.returncode, 0, out.stdout + out.stderr)

    def test_probe_rerun(self):
        sys.path.insert(0, str(PKT))
        import settle

        image = settle.x.load_image()
        self.assertEqual(hashlib.sha256(image.blob).hexdigest(), settle.DIGEST)
        w = settle.probe(image, "ABC", 4)
        self.assertEqual(w.path.count("user"), 3)
        self.assertEqual(w.path.count("join"), 2)
        self.assertEqual(w.path[-1], "event")
        self.assertIn("probe users 3 threads 4: phase end 0x54aa9df reached", (PKT / "probe.log").read_text())

    def test_scenario_rerun(self):
        sys.path.insert(0, str(PKT))
        import settle

        image = settle.x.load_image()
        want = {l.split(" ")[0]: l for l in settle.VECTORS.read_text().splitlines()}
        spec = next(s for s in settle.specs() if s[0] == "cross_negative")
        head, tail, path, _ = settle.scenario(image, spec, 2, "fifo")
        self.assertEqual(head + " => " + tail, want["cross_negative"])
        self.assertEqual(path["user"], 3)
        log = (PKT / "settle.log").read_text()
        self.assertIn("vectors sha256 " + hashlib.sha256(settle.VECTORS.read_bytes()).hexdigest(), log)


if __name__ == "__main__":
    unittest.main()
