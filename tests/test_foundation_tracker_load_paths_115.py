"""Replay RE-001-node115-foundation-tracker-load-paths against node #115 (#3906): the firewall_ips loader 0x2c7f100."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-node115-foundation-tracker-load-paths"


class TrackerLoadPaths(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-node115-foundation-tracker-load-paths/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['./README.md', './base/Cargo.toml', './base/src/boundary.rs', './base/src/file_mod_time_tracker.rs', './base/src/l1_map.rs', './base/src/lib.rs', './base/src/node_files.rs', './base/src/prealloc.rs', './base/src/static_config.rs', './base/src/u.rs', './bodies.bin', './candidate.bin', './candidate.json', './candidate.py', './harness/Cargo.lock', './harness/Cargo.toml', './harness/src/main.rs', './offline.log', './packet.json', './rebuild.py', './records.json'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            expected, name = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), expected, name)

    def test_replay_and_registry(self):
        run = subprocess.run([sys.executable, "-B", str(PACKET / "rebuild.py")], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stderr)
        totals = json.loads(run.stdout.splitlines()[0])
        self.assertEqual((totals["functions"], totals["bytes"], totals["raw_equal_bytes"]), (1, 595, 504))
        self.assertIn("negative controls rejected: 5", run.stdout)
        packet = json.loads((PACKET / "packet.json").read_text())
        records = json.loads((PACKET / "records.json").read_text())["records"]
        self.assertEqual([r["start"] for r in records], [0x2c7f100])
        windows = json.loads((ROOT / packet["shard"]).read_text())["windows"]
        self.assertEqual([(w["start"], w["end"]) for w in windows], [(r["start"], r["end"]) for r in records])
        self.assertTrue(all(w["component"] == "foundation" and "dependency" not in w for w in windows))

    def test_calls_the_firewall_ips_reader(self):
        records = json.loads((PACKET / "records.json").read_text())["records"]
        readers = [[c[2] for c in r["callees"] if "read_from_file" in c[0]] for r in records]
        self.assertEqual(readers, [["0x26a3cb0"]])


    def test_reload_candidates(self):
        run = subprocess.run([sys.executable, "-B", str(PACKET / "candidate.py")], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stderr)
        rows = [json.loads(line) for line in run.stdout.splitlines()]
        self.assertEqual([(r["start"], r["target_bytes"], r["candidate_bytes"], r["equal"], r["equal_mnemonics"]) for r in rows],
                         [("0x2c7e9d0", 1207, 1176, False, 275), ("0x57d27d0", 1207, 1176, False, 275)])
        windows = json.loads((ROOT / "research/byte-windows/foundation-tracker-reload-candidate.json").read_text())["windows"]
        self.assertEqual([w["start"] for w in windows], [0x2c7e9d0, 0x57d27d0])
        # Matched since: the rows have the rebuild of RE-001-node115-foundation-tracker-reload-ring, not this candidate.
        self.assertTrue(all("tracker-reload-ring" in (w.get("prior_candidate") or w)["source"]["path"] and "comparison_mode" not in w for w in windows))


if __name__ == "__main__":
    unittest.main()
