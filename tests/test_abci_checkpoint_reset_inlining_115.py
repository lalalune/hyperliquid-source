"""RE-009 #3923: the measured checkpoint reset cutoffs do not yield the #115 call split."""
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import unittest

PACKET = Path(__file__).resolve().parents[1] / "research/work-items/RE-009-i3923-checkpoint-reset-inlining"
spec = importlib.util.spec_from_file_location("checkpoint_reset_probe", PACKET / "probe.py")
probe = importlib.util.module_from_spec(spec)
spec.loader.exec_module(probe)


class CheckpointReset(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.doc = json.loads((PACKET / "results.json").read_bytes())

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-009-i3923-checkpoint-reset-inlining/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'inline.log', 'probe.py', 'results.json', 'threshold-100.bin', 'threshold-101.bin'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            expected, name = line.split("  ")
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), expected, name)

    def test_reset_split(self):
        probe.validate(self.doc)
        target = self.doc["target"]
        self.assertEqual((target["size"], target["instructions"]), (1033, 231))
        self.assertEqual([len(target["calls"][k]) for k in ("worker", "exit")], [1, 1])
        rows = self.doc["builds"]
        self.assertEqual([r["size"] for r in rows], [910, 1036, 1036, 1093, 1093])
        self.assertEqual([len(r["calls"]["worker"]) for r in rows], [2, 0, 0, 0, 0])
        self.assertEqual([len(r["calls"]["exit"]) for r in rows], [2, 2, 2, 1, 1])

    def test_corruption_controls(self):
        for path, value in (
            (("target", "calls", "worker"), []),
            (("builds", 0, "limit"), 101),
            (("builds", 1, "instructions"), 231),
            (("builds", 2, "body_sha256"), "0" * 64),
            (("builds", 3, "calls", "exit"), [1]),
            (("builds", 4, "decisions", "worker", 0, "inlined"), False),
        ):
            bad = copy.deepcopy(self.doc)
            obj = bad
            for key in path[:-1]:
                obj = obj[key]
            obj[path[-1]] = value
            with self.subTest(path=path), self.assertRaises(ValueError):
                probe.validate(bad)
