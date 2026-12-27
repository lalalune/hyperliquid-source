"""RE-001 #3906 #3908 #3914 #3925 #3928: Visitor::expecting windows that rested on another text of the same length, compiled with the real text."""
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-node115-five-expecting-texts"
REL = PACKET.relative_to(ROOT).as_posix()
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import byte_progress  # noqa: E402
from replaced_rows import ReplacedRows  # noqa: E402

SAME = "id", "target", "start", "end", "target_body_sha256"    # a later owner move keeps the repair


class FiveExpectingTexts(unittest.TestCase):
    def test_manifest(self):
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (PACKET / "MANIFEST.sha256").read_text().splitlines() if line.strip()), ['README.md', 'comparison.json', 'expecting.o.xz', 'expecting.rs', 'offline.log', 'placed.bin', 'repair.py', 'texts.tsv'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split("  ")
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_bodies_recompute_and_controls_are_refused(self):
        done = subprocess.run([sys.executable, "-B", str(PACKET / "repair.py"), "--check"], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(done.returncode, 0, done.stderr)
        refused = json.loads(done.stdout.split("controls refused: ")[1])
        self.assertEqual(refused["run of x of the right length"], 369)
        self.assertEqual(refused["a window moved by 16 bytes"], 369)
        self.assertEqual(refused["a flipped byte outside the field"], 3 * 369)
        self.assertGreater(refused["another real text of the same length"], 200)

    def test_registry_rows_reach_these_bodies(self):
        doc = json.loads((PACKET / "comparison.json").read_text())
        records = [r for r in doc["records"] if r["replaces"]]
        self.assertEqual((len(doc["records"]), len(records)), (369, 67))
        registry = byte_progress.load_registry(ROOT)
        chain, rows = ReplacedRows(ROOT, registry), {w["id"]: w for w in registry["windows"]}
        for r in records:
            row = chain.pinned(rows[r["id"]], lambda w: w["source"]["path"] == REL + "/placed.bin")
            self.assertEqual((row["start"], row["end"], row["source"]["body_sha256"]), (r["start"], r["end"], r["source_body_sha256"]))
            self.assertTrue(chain.compare(row)["raw_equal"])
            older = [x["source"]["path"] for x in chain.chain(row, SAME)][1:]
            self.assertIn(r["earlier_compiled_source"], older)
        for r in doc["records"]:
            self.assertEqual(r["replaces"], r["text"] != r["text_before"])
            self.assertEqual(len(r["text"]), len(r["text_before"]))
            if not r["replaces"]:
                self.assertTrue(any(x["source"]["path"] == r["earlier_compiled_source"] for x in chain.chain(rows[r["id"]], SAME)), r["id"])


if __name__ == "__main__":
    unittest.main()
