"""RE-001 #3929: the relocation fields of 24 windows that landed after their component's placement packet."""
import contextlib
import hashlib
import io
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ITEMS = ROOT / "research/work-items"
FILLED = ITEMS / "RE-001-i3929-late-windows-relocations-final"
sys.path[:0] = [str(ITEMS / "RE-001-node115-relocation-engine"), str(ROOT / "tools"), str(ROOT / "tests")]
import byte_progress  # noqa: E402
import engine  # noqa: E402
from replaced_rows import ReplacedRows  # noqa: E402


def load(path):
    return json.loads(path.read_text())


class LateWindowRelocations(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.filled = load(FILLED / "comparison.json")

    def test_manifests(self):
        for packet in (FILLED,):
            self.assertEqual({line.split("  ", 1)[1] for line in (packet / "MANIFEST.sha256").read_text().splitlines() if line.strip()}, {'README.md', 'comparison.json', 'offline.log', 'packet.json', 'placed.bin', 'previous.json', 'rebuild.py', 'skipped.json', 'windows.json', 'witnesses.json'})
            for line in (packet / "MANIFEST.sha256").read_text().splitlines():
                digest, name = line.split("  ")
                self.assertEqual(hashlib.sha256((packet / name).read_bytes()).hexdigest(), digest, name)

    def test_windows_with_known_mismatches_stay_out(self):
        known = set(load(FILLED / "skipped.json"))
        self.assertEqual(len(known), 9)
        self.assertFalse(known & {r["id"] for r in self.filled["records"]})

    def test_fields_are_recomputed_with_controls(self):
        with contextlib.redirect_stdout(io.StringIO()):
            engine.write(FILLED, True)
            done = engine.self_test(FILLED)
        self.assertEqual(done["flipped code byte refused"], 24)
        s = self.filled["summary"]
        self.assertEqual((s["windows"], s["raw_equal_windows"], s["raw_equal_bytes"], s["left_open"]), (24, 24, 68128, {}))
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
