import collections
import csv
import hashlib
import json
import re
import runpy
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-001-node115-l1-shared-binary-inventory"
MODULES = ("l1_shared_inventory", "bodykeys", "features", "scan", "shapes", "spec")


def rows(name):
    with (PKT / name).open() as f:
        return list(csv.DictReader(f, delimiter="\t", quoting=csv.QUOTE_NONE))


class L1SharedBinaryInventory115Test(unittest.TestCase):
    """The tables and their totals. `l1_shared_inventory.py --check` and `measure.py --check` decide and measure again from the binary."""

    @classmethod
    def setUpClass(cls) -> None:
        sys.path.insert(0, str(PKT))
        cls.old = {n: sys.modules.pop(n) for n in MODULES if n in sys.modules}
        import l1_shared_inventory
        cls.I = l1_shared_inventory
        cls.rows = rows("inventory.tsv")
        cls.summary = json.loads((PKT / "summary.json").read_text())
        cls.measure = json.loads((PKT / "measure.json").read_text())
        cls.owned = [r for r in cls.rows if r["decision"] == "owned"]

    @classmethod
    def tearDownClass(cls) -> None:
        sys.path.remove(str(PKT))
        for n in MODULES:
            sys.modules.pop(n, None)
        sys.modules.update(cls.old)

    def test_manifest(self) -> None:
        listed = set()
        for line in (PKT / "MANIFEST.sha256").read_text().splitlines():
            digest, rel = line.split(None, 1)
            listed.add(rel)
            self.assertEqual(hashlib.sha256((PKT / rel).read_bytes()).hexdigest(), digest, rel)
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-node115-l1-shared-binary-inventory/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodykeys.py', 'calls.tsv', 'checks.py', 'data.tsv', 'decisions.tsv', 'differences.tsv', 'features.py', 'inventory.tsv', 'l1_shared_inventory.py', 'l1_shared_moves.py', 'measure.json', 'measure.py', 'moved.tsv', 'moves.tsv', 'offline.log', 'on-hold.tsv', 'open.tsv', 'operands.tsv', 'peer-yes.tsv', 'registered-near.tsv', 'scan.py', 'shapes.py', 'spec.py', 'summary.json', 'undecided.tsv', 'unwind.tsv'])
        self.assertEqual(listed, {p.name for p in PKT.iterdir() if p.is_file()} - {"MANIFEST.sha256"})

    def test_totals_and_tables_follow_from_the_inventory(self) -> None:
        self.assertEqual(len({r["start"] for r in self.rows}), len(self.rows))
        now = self.I.summarize(self.rows)
        self.assertEqual({k: self.summary[k] for k in now}, now)
        for name, text in self.I.tables(self.rows).items():
            self.assertEqual(text, (PKT / name).read_text(), name)

    def test_registration_is_no_evidence(self) -> None:
        self.assertTrue(all(r["strength"] in ("strong", "probable") for r in self.owned))
        self.assertTrue(all(r["rule"] in ("R1", "R2b", "R4", "R5a", "P") for r in self.owned))
        hold = {r["start"] for r in rows("on-hold.tsv")}
        for r in self.rows:
            if r["owner_on_main"] == "l1-shared" and r["decision"] == "undecided":
                self.assertIn(r["start"], hold)
        self.assertFalse(hold & {r["start"] for r in self.owned})

    def test_the_two_quorum_tests_are_decided_by_their_bodies(self) -> None:
        by = {r["start"]: r for r in self.rows}
        for a in ("0x3686d90", "0x36872c0"):
            self.assertEqual((by[a]["decision"], by[a]["rule"], by[a]["strength"]), ("owned", "R4", "strong"))
            self.assertIn("tested: maps-of:", by[a]["evidence"])

    def test_moves_respect_the_other_session(self) -> None:
        agreed = {r["start"] for r in rows("peer-yes.tsv")}
        peer = {"action-wire", "bridge", "fees", "transport"}
        for r in rows("moves.tsv"):
            self.assertIn(r["strength"], ("strong", "probable"), r["start"])
            touches = bool({r["owner_on_main"].split("/")[0], r["proposed"].split("/")[0]} & peer)
            # These two #115 visitors also touch action-wire. Publication takes priority.
            if re.search(r"\bQuorumStatus\b", r["evidence"]):
                expected = "waits"
            elif r["start"] in agreed:
                expected = "agreed"
            else:
                expected = "peer" if touches else "now"
            self.assertEqual(r["scope"], expected, r["start"])
        self.assertEqual({r["start"] for r in rows("moves.tsv")
                          if r["scope"] == "waits" and r["owner_on_main"] == "action-wire"},
                         {"0x3669cd0", "0x535b1f0"})

    def test_recorded_moves_can_be_undone(self) -> None:
        moved, log = rows("moved.tsv"), {}
        with (ROOT / "research/work-items/RE-001-node115-function-owners/moved-windows.tsv").open() as f:
            for r in csv.DictReader(f, delimiter="\t"):
                log.setdefault(r["window_id"], []).append(r)
        before = runpy.run_path(str(PKT / "l1_shared_moves.py"))["before"]
        owner = lambda o: dict(zip(("component", "dependency"), o.split("/")))  # noqa: E731
        by = {r["start"]: r for r in self.rows}
        for r in moved:
            self.assertIn(r["strength"], ("strong", "probable"))
            self.assertNotEqual(r["old_owner"], r["new_owner"])
            new = r["new_owner"].partition("/")
            self.assertIn((r["start"], new[0], new[2]), [(e["start_va"], e["new_component"], e["new_dependency"]) for e in log[r["window_id"]]])
            decision = by[r["start"]]["decision"]
            self.assertEqual("l1-shared" if decision == "owned" else decision.partition(":")[2], r["new_owner"], r["start"])
            w = {"id": r["window_id"], **owner(r["new_owner"])}
            self.assertEqual(before([w]), [{"id": r["window_id"], **owner(r["old_owner"])}])
            layered = before([{**w, "prior_candidate": {**w, "start": 1}}])[0]
            self.assertEqual(layered["prior_candidate"], {"id": r["window_id"], **owner(r["old_owner"]), "start": 1})
            other = {"id": r["window_id"], "component": "staking"}
            self.assertIs(before([other])[0], other)
        self.assertEqual(len({r["start"] for r in moved}), len(moved))

    def test_measured_tables_add_up(self) -> None:
        unwind = rows("unwind.tsv")
        self.assertEqual([r["start"] for r in unwind], [r["start"] for r in self.owned])
        self.assertEqual(dict(sorted(collections.Counter(r["verdict"] for r in unwind).items())), self.measure["unwind"])
        for section in (".rodata", ".data.rel.ro", ".data"):
            mine = [r for r in rows("data.tsv") if r["section"] == section]
            self.assertEqual(len(mine), self.measure[section]["referenced_addresses"])
            self.assertEqual(sum(not r["window"] for r in mine), self.measure[section]["without"])
        called = [r for r in rows("calls.tsv") if r["how"] != "address"]
        self.assertEqual([r["target"] for r in called if r["compare_state"] == "none"], self.measure["call_targets"]["without_a_window"])
        operands = rows("operands.tsv")
        self.assertLessEqual({r["start"] for r in operands}, {r["start"] for r in self.owned})
        self.assertEqual(sum(int(r["not_recorded"]) for r in operands), self.measure["operands"]["not recorded in the evidence"])

    def test_corrupted_rows_are_noticed(self) -> None:
        for key, value in (("decision", "library"), ("bytes", "1"), ("compare_state", "none"), ("strength", "weak"), ("owner_on_main", "fees")):
            changed = [dict(r) for r in self.rows]
            next(r for r in changed if r["decision"] == "owned" and r[key] != value)[key] = value
            now = self.I.summarize(changed)
            self.assertNotEqual({k: self.summary[k] for k in now}, now, key)

    def test_keys_need_every_part(self) -> None:
        covered = self.I.bodykeys.covered
        self.assertTrue(covered(("s:user_to_multi_s", "s:ti_sig_signers"), "user_to_multi_sig_signers"))
        self.assertFalse(covered(("s:user_to_multi_s", "s:signers"), "user_to_multi_sig_signers"))
        self.assertTrue(covered(("b:?ks",), "vks"))
        self.assertFalse(covered(("b:?ks",), "hvs"))


if __name__ == "__main__":
    unittest.main()
