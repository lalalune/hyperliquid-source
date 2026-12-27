"""Evidence check for RE-007-node115-risk-position-close (issue #3920)."""
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-007-node115-risk-position-close"
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402


class Packet(unittest.TestCase):
    def test_committed_body(self):
        run = subprocess.run([sys.executable, "-B", str(PACKET.relative_to(ROOT) / "verify.py"), "--check"],
                             cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn("PASS committed body close 0x4201dd0 796 B, raw-equal 746 non-relocation diffs 0", run.stdout)
        self.assertIn("PASS committed body debit 0x42020f0 869 B, raw-equal 823 non-relocation diffs 0", run.stdout)
        self.assertIn("PASS committed body set_table 0x4202c80 892 B, raw-equal 846 non-relocation diffs 0", run.stdout)

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-007-node115-risk-position-close/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'close.rs', 'debit.rs', 'offline.log', 'records.json', 'table.rs', 'verify.py'])
        run = subprocess.run(["sha256sum", "-c", "MANIFEST.sha256"], cwd=PACKET, capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)

    def test_registered_once(self):
        windows = [w for w in byte_progress.load_registry(ROOT)["windows"] if w["target"] == "node115"]
        for rec in json.loads((PACKET / "records.json").read_text())["records"]:
            hits = [w for w in windows if w["start"] < rec["end"] and w["end"] > rec["start"]]
            self.assertEqual([(w["id"], w["start"], w["end"]) for w in hits], [(rec["id"], rec["start"], rec["end"])])


if __name__ == "__main__":
    unittest.main()
