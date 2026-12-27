"""l1-shared relocation fields placed by compiled content (#3914): digests, registry and replay."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import load_registry

NAME = "research/work-items/RE-010-i3914-l1-shared-content-relocations"
PACKET = ROOT / NAME


class ContentRelocations(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-010-i3914-l1-shared-content-relocations/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'content.json', 'offline.log', 'placed.bin', 'records.json', 'verify.py'])
        rows = [line.split("  ", 1) for line in (PACKET / "MANIFEST.sha256").read_text().splitlines()]
        self.assertEqual({r[1] for r in rows}, {p.name for p in PACKET.iterdir() if p.is_file()} - {"MANIFEST.sha256"})
        for digest, name in rows:
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_registry_uses_the_placed_bodies(self):
        records = json.loads((PACKET / "records.json").read_text())["records"]
        here = {}
        for w in load_registry(ROOT)["windows"]:
            cur = w
            while cur and cur.get("source", {}).get("path") != NAME + "/placed.bin":
                cur = cur.get("prior_candidate")
            if cur:
                self.assertEqual((w["start"], w["end"], w["target_body_sha256"]),
                                 (cur["start"], cur["end"], cur["target_body_sha256"]))
                here[cur["start"]] = cur
        self.assertEqual(set(here), {r["start"] for r in records})
        for r in records:
            w = here[r["start"]]
            self.assertEqual((w["id"], w["end"], w["source"]["offset"], w["source"]["body_sha256"], w["component"]),
                             (r["id"], r["end"], r["source_offset"], r["source_body_sha256"], "l1-shared"))

    def test_replay_and_controls(self):
        run = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py")], capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertIn("fields placed 885 ", run.stdout)
        self.assertIn("'moved_destinations_rejected': 885, 'flipped_bits_rejected': 43", run.stdout)


if __name__ == "__main__":
    unittest.main()
