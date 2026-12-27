import json
import subprocess
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
PACKET = REPO / "research" / "work-items" / "RE-009-node115-indexed-artifact-typed"
BIN = REPO / "artifacts" / "node" / "115" / "hl-node"
EXTENTS = [(0x14FFDA0, 0x14FFEB8), (0x14FFEC0, 0x14FFFD0), (0x14FFFD0, 0x15000DA), (0x15000E0, 0x15001E7),
           (0x14FF880, 0x14FF972), (0x15001F0, 0x1500465)]


class TestIndexedArtifactTyped115(unittest.TestCase):
    def test_manifest_sha256(self) -> None:
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-009-node115-indexed-artifact-typed/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'build.sh', 'controls.py', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/b/Cargo.toml', 'harness/b/src/main.rs', 'harness/l/Cargo.toml', 'harness/l/src/lib.rs', 'match.json', 'match.py', 'offline.log', 'rebuilt.bin'])
        res = subprocess.run(["sha256sum", "-c", "MANIFEST.sha256"], cwd=PACKET,
                             capture_output=True, text=True, check=False)
        self.assertEqual(res.returncode, 0, msg=res.stdout + res.stderr)

    @unittest.skipUnless(BIN.exists(), "captured binary not present")
    def test_verify_static(self) -> None:
        res = subprocess.run([sys.executable, "-B", str(PACKET / "match.py"), "--verify"], cwd=REPO,
                             capture_output=True, text=True, check=False)
        self.assertEqual(res.returncode, 0, msg=res.stdout + res.stderr)
        self.assertEqual(res.stdout.count("unmasked equal True"), 6)
        self.assertIn("match.json reproduces: True", res.stdout)
        log = (PACKET / "offline.log").read_text()
        log_bounds = {}
        for line in log.splitlines():
            if ", relocations bound " in line:
                prefix, frac = line.rsplit(", relocations bound ", 1)
                b, tot = (int(x) for x in frac.split("/"))
                log_bounds[prefix] = (b, tot)
        seen = 0
        for line in res.stdout.splitlines():
            if ", relocations bound " in line:
                prefix, frac = line.rsplit(", relocations bound ", 1)
                b, tot = (int(x) for x in frac.split("/"))
                self.assertIn(prefix, log_bounds)
                lb, ltot = log_bounds[prefix]
                self.assertEqual(tot, ltot)
                self.assertGreaterEqual(b, lb)
                seen += 1
        self.assertEqual(seen, 6)

    def test_log_records_object_and_controls(self) -> None:
        log = (PACKET / "offline.log").read_text()
        self.assertEqual(log.count("equals rebuilt.bin and named relocations: True"), 6)
        self.assertIn("control unmodified: 0x14ffda0 [280]/1; 0x14ffec0 [272]/1; 0x14fffd0 [266]/1; "
                      "0x15000e0 [263]/1; 0x14ff880 [242]/1; 0x15001f0 [629]/1", log)
        self.assertIn("control codegen-units-16: 0x14ffda0 [305]/0", log)
        self.assertIn("control no-function-pointer: 0x14ffda0 [277]/0", log)

    def test_registered_windows(self) -> None:
        recs = json.loads((PACKET / "match.json").read_text())["records"]
        shard = json.loads((REPO / "research" / "byte-windows" / "storage-p01-rebuilds.json").read_text())
        wins = dict((w["start"], w) for w in shard["windows"] if w["id"].startswith("node115-p01-indexed-artifact-"))
        self.assertEqual(sorted(wins), sorted(s for s, _ in EXTENTS))
        for rec in recs:
            w = wins[rec["start"]]
            self.assertEqual((w["end"], w["target_body_sha256"], w["component"]),
                             (rec["end"], rec["target_body_sha256"], "node-runtime"))
            self.assertTrue(rec["unmasked_equal"])


if __name__ == "__main__":
    unittest.main()
