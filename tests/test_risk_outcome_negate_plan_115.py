"""RE-007-node115-outcome-negate-plan: 0x3c01a40 from ordinary rustc, with its destinations and controls."""
import copy
from hashlib import sha256
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
P = ROOT / "research/work-items/RE-007-node115-outcome-negate-plan"


class OutcomeNegatePlan(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location("outcome_negate_plan", P / "compare.py")
        cls.m = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.m)
        cls.node = cls.m.Node()
        (cls.record, cls.body), = cls.m.load()

    def test_manifest(self):
        lines = [line.split("  ", 1) for line in (P / "MANIFEST.sha256").read_text().splitlines()]
        self.assertEqual({n for _, n in lines}, {str(f.relative_to(P)) for f in P.rglob("*") if f.is_file() and "__pycache__" not in f.parts} - {"MANIFEST.sha256"})
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-007-node115-outcome-negate-plan/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'body.bin', 'build.sh', 'compare.py', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/bin/Cargo.toml', 'harness/bin/src/main.rs', 'harness/ext/Cargo.toml', 'harness/ext/src/err.rs', 'harness/ext/src/lib.rs', 'harness/l1/Cargo.toml', 'harness/l1/src/lib.rs', 'harness/l1/src/outcome.rs', 'harness/l1/src/qtys/impl_wei.rs', 'harness/l1/src/qtys/mod.rs', 'harness/l1/src/spot.rs', 'harness/l1/src/users.rs', 'offline.log', 'placed.bin', 'records.json'])
        for digest, name in lines:
            self.assertEqual(sha256((P / name).read_bytes()).hexdigest(), digest, name)

    def test_whole_function(self):
        numbers, placed = self.m.verify(self.node, self.record, self.body)
        self.assertEqual(numbers, dict(raw_equal=1752, fixed=1743, fixed_equal=1743))
        self.assertEqual(placed, (P / "placed.bin").read_bytes())
        self.assertEqual(self.record["frame_padding"], dict(built=6, node=2))

    def test_every_control_is_refused(self):
        self.assertEqual(self.m.controls(self.node, self.record, self.body), 1822)

    def test_two_symbols_at_one_address_need_equal_code(self):
        bad = copy.deepcopy(self.record)
        self.assertEqual(len(bad["same_code"]), 1)
        bad["same_code"] = []
        with self.assertRaises(ValueError):
            self.m.verify(self.node, bad, self.body)

    def test_every_destination_is_registered(self):
        self.assertEqual([hex(a) for a, what in self.m.registry([self.record]).items() if what is None], [])

    def test_registered_window(self):
        shard = json.loads((ROOT / "research/byte-windows/four-risk-outcome-negate-plan.json").read_text())
        row, = [w for w in shard["windows"] if w["start"] == 0x3C01A40]
        self.assertEqual((row["end"], row["component"], row["target"]), (0x3C02183, "risk", "node115"))
        self.assertIn("owner is a lead", row["label"])
        self.assertEqual(row["target_body_sha256"], self.record["target_body_sha256"])


if __name__ == "__main__":
    unittest.main()
