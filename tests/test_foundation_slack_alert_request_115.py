"""Replay the #115 Slack alert request packet: stored bodies, static claims, registration and manifest."""
from hashlib import sha256
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import load_registry  # noqa: E402

REL = "research/work-items/RE-001-node115-foundation-slack-alert-request"
PACKET = ROOT / REL
SIZES = {0x155FA10: 67, 0x1585050: 2360, 0x15A0890: 2628}


class SlackAlertRequest(unittest.TestCase):
    def run_packet(self, script):
        return subprocess.check_output([sys.executable, "-B", str(PACKET / script)], cwd=ROOT, text=True)

    def test_static_claims(self):
        self.assertEqual(self.run_packet("verify.py"), (PACKET / "static.log").read_text())

    def test_stored_bodies_and_negative_controls(self):
        out = self.run_packet("rebuild.py")
        self.assertIn('"functions": 3', out)
        self.assertIn('"relaxed_tls_sites": 4', out)
        self.assertIn("negative controls rejected: 16", out)

    def test_each_extent_has_one_window(self):
        windows = [w for w in load_registry(ROOT)["windows"] if w["target"] == "node115"]
        for start, size in SIZES.items():
            rows = [w for w in windows if w["start"] < start + size and start < w["end"]]
            self.assertEqual([(w["start"], w["end"], w["component"], (w.get("prior_candidate") or w)["evidence"]) for w in rows],
                             [(start, start + size, "foundation", f"{REL}/records.json")])

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-node115-foundation-slack-alert-request/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'forms.log', 'forms.py', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/src/build_mode.rs', 'harness/src/lib.rs', 'harness/src/lu.rs', 'harness/src/main.rs', 'harness/src/slack_alert.rs', 'harness/up/Cargo.toml', 'harness/up/src/lib.rs', 'offline.log', 'packet.json', 'rebuild.py', 'records.json', 'static.log', 'verify.py'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split("  ")
            self.assertEqual(sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)


if __name__ == "__main__":
    unittest.main()
