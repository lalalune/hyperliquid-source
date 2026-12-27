"""Replay the #115 Slack alert future drop glue packet: stored bodies, static claims and attribution."""
from hashlib import sha256
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import load_registry  # noqa: E402
from packet_files import as_registered  # noqa: E402

REL = "research/work-items/RE-001-node115-foundation-slack-alert-futures"
PACKET = ROOT / REL
SIZES = {0x1589E80: 234, 0x15AACA0: 234, 0x1589FF0: 305, 0x15AAF10: 305, 0x158C120: 393, 0x15AD750: 393}


class SlackAlertFutures(unittest.TestCase):
    def run_packet(self, script):
        return subprocess.check_output([sys.executable, "-B", str(PACKET / script)], cwd=ROOT, text=True)

    def test_static_claims(self):
        self.assertEqual(self.run_packet("verify.py"), (PACKET / "static.log").read_text())

    def test_stored_bodies_and_negative_controls(self):
        out = self.run_packet("rebuild.py")
        self.assertIn('"functions": 6', out)
        self.assertIn("negative controls rejected: 5", out)

    def test_each_extent_has_one_window(self):
        windows = [w for w in as_registered(load_registry(ROOT)["windows"], PACKET.name) if w["target"] == "node115"]
        for start, size in SIZES.items():
            rows = [w for w in windows if w["start"] < start + size and start < w["end"]]
            self.assertEqual([(w["start"], w["end"], w["component"], (w.get("prior_candidate") or w)["evidence"]) for w in rows],
                             [(start, start + size, "foundation", f"{REL}/records.json")])

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-node115-foundation-slack-alert-futures/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'forms.log', 'forms.py', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/src/main.rs', 'offline.log', 'packet.json', 'rebuild.py', 'records.json', 'static.log', 'verify.py'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split("  ")
            self.assertEqual(sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)


if __name__ == "__main__":
    unittest.main()
