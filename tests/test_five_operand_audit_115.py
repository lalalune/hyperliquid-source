"""RE-001 #3925 #3928 #3908 #3914 #3906: do compiled operands of five components hold what node #115 holds at the address they reach?"""
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-node115-five-operand-audit"


def run(*args):
    return subprocess.run([sys.executable, "-B", *map(str, args)], cwd=ROOT, capture_output=True, text=True)


class FiveOperandAudit(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-node115-five-operand-audit/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'audit.py', 'by_source.tsv', 'components.txt', 'counts.json', 'evidence.json.xz', 'findings.tsv.xz', 'lib.py', 'node.py', 'notable.tsv', 'offline.log', 'origin.py', 'records.py', 'reuse.py', 'reuse.tsv'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split("  ")
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_every_class_recomputes_and_controls_are_refused(self):
        done = run(PACKET / "audit.py", "--check")
        self.assertEqual(done.returncode, 0, done.stderr)
        refused = json.loads(done.stdout.split("controls refused: ")[1].splitlines()[0])
        for name in ("run of one letter", "flipped byte", "address moved by one", "Location line changed", "jump table entry moved"):
            self.assertGreater(refused[name], 20, name)

    def test_reused_bodies(self):
        done = run(PACKET / "reuse.py")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("the 4 known wrong transport copies are refused", done.stdout)

    def test_open_fields_are_counted_as_open(self):
        counts = json.loads((PACKET / "counts.json").read_text())
        for component, classes in counts["fields"].items():
            by_scope = [s[component] for s in counts["fields_by_scope"].values() if component in s]
            for name, x in classes.items():
                self.assertEqual(x["fields"], sum(s.get(name, {"fields": 0})["fields"] for s in by_scope), (component, name))
        self.assertEqual(sum(x["not recorded in the evidence"]["fields"] for x in counts["fields"].values()), sum(n for _, n in counts["not_recorded_by_origin"]))


if __name__ == "__main__":
    unittest.main()
