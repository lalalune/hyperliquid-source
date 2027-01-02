"""Functions node #115 dispatches actions with, and the open part of that list (#3924)."""
import copy
import importlib.util
import json
from pathlib import Path
import unittest

PACKET = Path(__file__).resolve().parents[1] / "research/work-items/RE-010-node115-action-dispatch-scope"
spec = importlib.util.spec_from_file_location("action_dispatch_scope_115", PACKET / "scope.py")
scope = importlib.util.module_from_spec(spec)
spec.loader.exec_module(scope)


class ActionDispatchScope(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.records = json.loads((PACKET / "records.json").read_text(encoding='utf-8'))
        cls.table = (PACKET / "scope.tsv").read_text(encoding='utf-8')
        cls.switches = (PACKET / "action-switches.tsv").read_text(encoding='utf-8')
        cls.facts = scope.Facts()

    def test_records_match_the_target(self):
        scope.check(self.facts, self.records, self.table, self.switches)

    def test_missing_function_is_rejected(self):
        lines = self.table.splitlines(True)
        for role in ("entry", "group", "private", "caller"):
            at = next(i for i, line in enumerate(lines) if line.split("\t")[3] == role)
            with self.assertRaisesRegex(ValueError, "list of " + role):
                scope.check(self.facts, self.records, "".join(lines[:at] + lines[at + 1:]), self.switches)

    def test_changed_facts_are_rejected(self):
        lines = self.table.splitlines(True)
        for column, value in ((1, "0x1"), (5, "9999"), (6, "9999"), (8, "bridge,evm,vaults")):
            row = lines[1].split("\t")
            row[column] = value
            with self.assertRaisesRegex(ValueError, "differs from the target"):
                scope.check(self.facts, self.records, "".join([lines[0], "\t".join(row)] + lines[2:]), self.switches)

    def test_switch_list_is_complete(self):
        lines = self.switches.splitlines(True)
        with self.assertRaisesRegex(ValueError, "action-switches.tsv"):
            scope.check(self.facts, self.records, self.table, "".join(lines[:1] + lines[2:]))
        found = set(int(line.split("\t")[0], 16) for line in lines[1:])
        routers = set(v for pair in scope.entries.COPIES.values() for v in pair)
        self.assertLessEqual(routers | set(scope.SELECTORS), found)

    def test_changed_count_is_rejected(self):
        bad = copy.deepcopy(self.records)
        bad["core_owned"]["functions"] += 1
        with self.assertRaisesRegex(ValueError, "records.json"):
            scope.check(self.facts, bad, self.table, self.switches)


if __name__ == "__main__":
    unittest.main()
