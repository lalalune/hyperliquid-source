"""Check the saved Tokio push result and replay the queue schedules against #115."""
import hashlib
from pathlib import Path
import subprocess
import sys
import unittest


ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-i11389-arc-slot-move"


class QueueBlockGrowth(unittest.TestCase):
    def test_evidence(self):
        names = {"README.md", "build.py", "verify.py", "offline.log", "Cargo.lock", "ownership.rs",
                 "comparison.tsv", "candidate.bin", "blocks.py", "blocks.tsv", "channels.rs",
                 "observer.rs", "observe.py", "growth.log"}
        payloads = [PACKET / name for name in names] + [Path(__file__).resolve()]
        pins = [(path.relative_to(ROOT).as_posix(), hashlib.sha256(path.read_bytes()).hexdigest())
                for path in payloads]
        expected = "".join(f"{digest}  {name}\n" for name, digest in sorted(pins))
        self.assertEqual((PACKET / "MANIFEST.sha256").read_bytes(), expected.encode())

    def test_racing_sends(self):
        traces = {}
        for line in (PACKET / "blocks.tsv").read_text().splitlines():
            key, count, log = line.split("\t")
            events = log.split()
            published = [int(e[1:]) for e in events if e.startswith("P")]
            self.assertEqual(sorted(published), list(range(int(count))))
            self.assertNotIn(key, traces)
            traces[key] = events
        self.assertEqual(len(traces), 17)
        self.assertEqual(traces["before"][32:], ["A0", "P33", "R0=34", "P32"])
        self.assertEqual(traces["after"][32:], ["A0", "P33", "R0=33", "P32"])
        for n in range(1, 9):
            events = traces[f"grow-{n}"]
            self.assertEqual([e for e in events if e.startswith("A")], ["A0"]*n)
            self.assertEqual([e for e in events if e.startswith("P")][32:32+n],
                             [f"P{i}" for i in reversed(range(32, 32+n))])
        for n in range(2, 9):
            events = traces[f"tail-{n}"]
            self.assertLess(events.index(f"P{32*n-1}"), events.index("P31"))
            self.assertLess(events.index("P31"), events.index(f"R0={33*n}"))
            self.assertEqual([e for e in events if e.startswith("R")],
                             [f"R{32*j}={33*n}" for j in range(n)])

    def test_both_instruction_models(self):
        job = subprocess.run([sys.executable, "-B", str(PACKET / "blocks.py")], cwd=ROOT,
                             check=True, text=True, stdout=subprocess.PIPE)
        self.assertIn("17 schedules, 672 prelinked states and one refusal", job.stdout)
        self.assertEqual(job.stdout.count("rejected +"), 9)


if __name__ == "__main__":
    unittest.main()
