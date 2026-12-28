"""Replay the #115 log stream path packet: stored bodies, static claims and attribution."""
from hashlib import sha256
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import load_registry  # noqa: E402

REL = "research/work-items/RE-001-node115-foundation-log-stream-path"
PACKET = ROOT / REL


class LogStreamPath(unittest.TestCase):
    def run_packet(self, script):
        return subprocess.check_output([sys.executable, "-B", str(PACKET / script)], cwd=ROOT, text=True)

    def test_static_claims(self):
        self.assertEqual(self.run_packet("verify.py"), (PACKET / "static.log").read_text())

    def test_stored_bodies_and_negative_controls(self):
        out = self.run_packet("rebuild.py")
        self.assertIn('"functions": 2', out)
        self.assertIn("negative controls rejected: 5", out)

    def test_each_extent_has_one_first_party_window(self):
        for start, end in ((0x15AE430, 0x15AE5AE), (0x16035E0, 0x160361A)):
            rows = [w for w in load_registry(ROOT)["windows"]
                    if w["target"] == "node115" and w["start"] < end and start < w["end"]]
            self.assertEqual([(w["start"], w["end"], w["component"], w.get("dependency"), (w.get("prior_candidate") or w)["evidence"]) for w in rows],
                             [(start, end, "foundation", None, f"{REL}/records.json")])

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-node115-foundation-log-stream-path/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'base/Cargo.toml', 'base/src/lib.rs', 'bodies.bin', 'forms.log', 'forms.py', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/src/main.rs', 'offline.log', 'packet.json', 'rebuild.py', 'records.json', 'static.log', 'verify.py'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split("  ")
            self.assertEqual(sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)


if __name__ == "__main__":
    unittest.main()
