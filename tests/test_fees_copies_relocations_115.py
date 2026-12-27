"""RE-004 #3913: the relocation fields of four fees windows whose callees are other compiled copies."""
import contextlib
import hashlib
import io
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ITEMS = ROOT / "research/work-items"
FILLED = ITEMS / "RE-004-i3913-fees-copies-relocations-final"
sys.path[:0] = [str(ITEMS / "RE-001-node115-relocation-engine"), str(ROOT / "tools"), str(ROOT / "tests")]
import byte_progress  # noqa: E402
import engine  # noqa: E402
from replaced_rows import ReplacedRows  # noqa: E402


def load(path):
    return json.loads(path.read_text())


class CopiesRelocations(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.filled = load(FILLED / "comparison.json")

    def test_manifests(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-004-i3913-fees-copies-relocations-final/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'callees.py', 'comparison.json', 'offline.log', 'packet.json', 'placed.bin', 'previous.json', 'rebuild.py', 'windows.json', 'witnesses.json'])
        for packet in (FILLED,):
            for line in (packet / "MANIFEST.sha256").read_text().splitlines():
                digest, name = line.split("  ")
                self.assertEqual(hashlib.sha256((packet / name).read_bytes()).hexdigest(), digest, name)

    def test_the_callees_are_copies_of_the_expected_functions(self):
        done = subprocess.run([sys.executable, "-B", str(FILLED / "callees.py")], capture_output=True, text=True)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertTrue((FILLED / "offline.log").read_text().startswith(done.stdout))

    def test_fields_are_recomputed_with_controls(self):
        with contextlib.redirect_stdout(io.StringIO()):
            engine.write(FILLED, True)
            done = engine.self_test(FILLED)
        self.assertEqual(done["flipped code byte refused"], 4)
        s = self.filled["summary"]
        self.assertEqual((s["windows"], s["raw_equal_windows"], s["raw_equal_bytes"], s["left_open"]), (4, 4, 6355, {}))
        self.assertEqual(s["predicted_independently"] + s["read_from_115"], s["placed"])

    def test_registry_rows_reach_these_bodies(self):
        registry = byte_progress.load_registry(ROOT)
        chain, rows = ReplacedRows(ROOT, registry), {w["id"]: w for w in registry["windows"]}
        rel = FILLED.relative_to(ROOT).as_posix() + "/placed.bin"
        for r in self.filled["records"]:
            row = chain.pinned(rows[r["id"]], lambda w: w["source"]["path"] == rel, ("id", "target", "start", "end", "target_body_sha256"))
            self.assertEqual(row["source"]["body_sha256"], r["source_body_sha256"])
            self.assertTrue(chain.compare(row)["raw_equal"])


if __name__ == "__main__":
    unittest.main()
