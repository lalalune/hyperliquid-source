"""RE-002-i11387-missing-row-parents and -cfg-if-const-hex-builds (Part of #11387)."""
import hashlib, json, subprocess, sys, tomllib, unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ITEMS = ROOT / "research/work-items"
PARENTS = ITEMS / "RE-002-i11387-missing-row-parents"
BUILDS = ITEMS / "RE-002-i11387-cfg-if-const-hex-builds"


class MissingRowParents(unittest.TestCase):
    def run_ok(self, *cmd):
        r = subprocess.run([sys.executable, "-B", *map(str, cmd)], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        return r.stdout

    def test_parents(self):
        out = self.run_ok(PARENTS / "parents.py", "--check")
        self.assertIn("rows.json reproduced: True", out)
        rows = {r["directory"]: r for r in json.loads((PARENTS / "rows.json").read_text())["rows"]}
        self.assertEqual(rows["curve25519-dalek-ng"]["needed_by"]["always"]["ed25519-consensus"]["fit"], ["4.1.0", "4.1.1"])
        self.assertEqual(rows["socket2-0.4.10"]["verdict"], "private_fork")

    def test_builds(self):
        self.assertIn("OK", self.run_ok(BUILDS / "compare.py", "verify"))
        lock = tomllib.loads((ROOT / "src/hl-node/Cargo.lock").read_text())["package"]
        self.assertEqual([p["version"] for p in lock if p["name"] == "cfg-if"], ["1.0.4"])

    def test_manifests(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-002-i11387-missing-row-parents/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'manifests.json', 'offline.log', 'parents.py', 'rows.json'])
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-002-i11387-cfg-if-const-hex-builds/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'builds.json', 'compare.py', 'offline.log'])
        for packet in (PARENTS, BUILDS):
            for line in (packet / "MANIFEST.sha256").read_text().splitlines():
                digest, name = line.split(maxsplit=1)
                self.assertEqual(hashlib.sha256((packet / name).read_bytes()).hexdigest(), digest, name)


if __name__ == "__main__":
    unittest.main()
