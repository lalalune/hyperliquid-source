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
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (PKT / "MANIFEST.sha256").read_text().splitlines() if line.strip()), ['../../../src/exchange/tests/begin_block_settlement_115.rs', '../../../src/exchange/tests/data/begin_block_settlement_115.tsv', '../../../src/exchange/tests/data/begin_block_settlement_dexes_115.tsv', '../../../tests/test_begin_block_settlement_115.py', 'README.md', 'dexes.log', 'probe.log', 'rust.log', 'settle.log', 'settle.py'])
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

    def test_isolated_mode_is_target_written(self):
        sys.path.insert(0, str(PKT))
        import settle

        want = {l.split(" ")[0]: l for l in settle.VECTORS.read_text().splitlines()}
        # A and C were set isolated by the gate 0x447c7d0 before their fills.
        rows = {a.split(":")[0]: a.split(":", 3)[3] for a in want["isolated"].split(" ")[5].split(",")}
        for user in ("A", "C"):
            mode, leverage = rows[settle.g.r.USERS[user].hex()].split("/")[1:3]
            self.assertEqual(mode, "1")
        self.assertIn("lev", repr(next(s for s in settle.specs() if s[0] == "isolated")[2]))

    def test_two_dex_rerun(self):
        sys.path.insert(0, str(PKT))
        import settle

        image = settle.x.load_image()
        want = {l.split(" ")[0]: l for l in settle.VECTORS2.read_text().splitlines()}
        spec = next(s for s in settle.specs_dexes() if s[0] == "two_dexes")
        head, tail, path, _ = settle.scenario_dexes(image, spec, 2, "fifo")
        self.assertEqual(head + " => " + tail, want["two_dexes"])
        self.assertEqual(path["settle"], 2)
        log = (PKT / "dexes.log").read_text()
        self.assertIn("dex vectors sha256 " + hashlib.sha256(settle.VECTORS2.read_bytes()).hexdigest(), log)


if __name__ == "__main__":
    unittest.main()
