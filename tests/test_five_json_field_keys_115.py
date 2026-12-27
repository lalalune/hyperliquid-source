"""RE-001 #3925 #3928: serde_json serialize_field windows that rested on synthetic field names, compiled with the names that #115 holds."""
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-node115-five-json-field-keys"
REL = PACKET.relative_to(ROOT).as_posix()
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import byte_progress  # noqa: E402
from replaced_rows import ReplacedRows  # noqa: E402


class FiveJsonFieldKeys(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-node115-five-json-field-keys/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'comparison.json', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/gen.py', 'harness/src/main.rs', 'keys.o.xz', 'offline.log', 'placed.bin', 'repair.py', 'windows.tsv'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split("  ")
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_bodies_recompute_and_controls_are_refused(self):
        done = subprocess.run([sys.executable, "-B", str(PACKET / "repair.py"), "--check"], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(done.returncode, 0, done.stderr)
        refused = json.loads(done.stdout.split("controls refused: ")[1])
        self.assertEqual(refused, {"a flipped byte outside the operands": 75, "a window moved by 16 bytes": 25,
                                   "another field name of the same length": 16, "synthetic key of the right length": 25})

    def test_registry_rows_reach_these_bodies(self):
        records = json.loads((PACKET / "comparison.json").read_text())["records"]
        registry = byte_progress.load_registry(ROOT)
        chain, rows = ReplacedRows(ROOT, registry), {w["id"]: w for w in registry["windows"]}
        self.assertEqual(len(records), 25)
        for r in records:
            row = chain.pinned(rows[r["id"]], lambda w: w["source"]["path"] == REL + "/placed.bin")
            self.assertEqual((row["start"], row["end"], row["source"]["body_sha256"]), (r["start"], r["end"], r["source_body_sha256"]))
            self.assertTrue(chain.compare(row)["raw_equal"])
            self.assertEqual(row["dependency"], "vendored-crates")


if __name__ == "__main__":
    unittest.main()
