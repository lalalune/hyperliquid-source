"""RE-001-node115-location-attribution-conflicts: manifest holds, recorded rows rejoin the pinned tsv, log matches."""
import hashlib, json, subprocess, sys, unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-001-node115-location-attribution-conflicts"


class LocationAttributionConflicts(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-node115-location-attribution-conflicts/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bincode.py', 'conflicts.json', 'conflicts.py', 'locfiles.py', 'offline.log', 'run.sh'])
        for line in (PKT / "MANIFEST.sha256").read_text().splitlines():
            h, name = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PKT / name.strip()).read_bytes()).hexdigest(), h, name)

    def test_verify(self):
        out = subprocess.run([sys.executable, "-B", str(PKT / "conflicts.py"), "--verify"], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(out.returncode, 0, out.stderr[-1500:])

    def test_recorded(self):
        d = json.loads((PKT / "conflicts.json").read_text())
        self.assertEqual(d["summary"]["other_only"]["windows"] + d["summary"]["dependency_with_fp"]["windows"], len(d["rows"]))
        for r in d["rows"]:
            self.assertTrue([f for f in r["location_files"] if not f.startswith("/")], r["id"])
        log = (PKT / "offline.log").read_text()
        self.assertIn(hashlib.sha256((PKT / "conflicts.json").read_bytes()).hexdigest(), log)
        self.assertNotIn("exit=1", log)


if __name__ == "__main__":
    unittest.main()
