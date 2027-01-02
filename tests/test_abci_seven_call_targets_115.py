"""Seven ABCI call targets from #3923, including the order-writer tail jump."""
import importlib.util
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-009-i3923-abci-seven-call-targets"
spec = importlib.util.spec_from_file_location("abci_target_owners", PACKET / "owners.py")
owners = importlib.util.module_from_spec(spec)
spec.loader.exec_module(owners)


class SevenCallTargets(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.records, cls.callers = owners.extract()

    def test_snapshot(self):
        self.assertEqual(owners.report(self.records, self.callers), (PACKET / "targets.tsv").read_text(encoding='utf-8'))
        self.assertEqual(sum(r[0] for r in self.records.values()), 18340)
        edges = [edge for group in self.callers.values() for edge in group]
        self.assertEqual(len(edges), 22)
        self.assertEqual(len({a for a, _, _ in edges}), 18)
        self.assertEqual([edge for edge in edges if edge[2] == "jmp"], [(0x260DF80, 0x260DFBC, "jmp")])

    def test_both_hyperliquidity_callers_required(self):
        for va in owners.GATES:
            for edge in self.callers[va]:
                altered = {**self.callers, va: [edge]}
                with self.assertRaisesRegex(ValueError, "gate and timed wrapper"):
                    owners.report(self.records, altered)

    def test_missing_field_writer(self):
        va = owners.ORDER
        size, digest, locations, calls = self.records[va]
        for callee in (0x260DFE0, 0x260E230):
            changed = {**self.records, va: (size, digest, locations, calls - {callee})}
            with self.assertRaisesRegex(ValueError, "relationships and client ID"):
                owners.report(changed, self.callers)

    def test_foreign_locations(self):
        for va in (*owners.LIBRARIES, owners.SAMPLER):
            size, digest, _, calls = self.records[va]
            changed = {**self.records, va: (size, digest, [(va, "other.rs", 169, 10)], calls)}
            with self.assertRaisesRegex(ValueError, "location"):
                owners.report(changed, self.callers)
