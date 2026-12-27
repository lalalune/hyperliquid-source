import csv
import gzip
import hashlib
import importlib.util
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-010-i3919-exchange-owned-inventory"
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import load_registry


class ExchangeOwnedInventory(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location("exchange_owned_inventory", PACKET / "inventory.py")
        cls.mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.mod)
        with (PACKET / "inventory.tsv").open() as f:
            cls.rows = list(csv.DictReader(f, delimiter="\t"))

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-010-i3919-exchange-owned-inventory/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'boundary.tsv', 'candidates.tsv', 'instances.py', 'inventory.py', 'inventory.tsv', 'offline.log'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            expected, name = line.split("  ")
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), expected, name)

    def test_rows_are_distinct_complete_functions(self):
        starts = [int(r["start"], 16) for r in self.rows]
        self.assertEqual(len(starts), len(set(starts)))
        for start, row in zip(starts, self.rows):
            self.assertEqual(self.mod.IMAGE.exact_fde(start), (start, int(row["end"], 16)))
            self.assertEqual(int(row["end"], 16) - start, int(row["bytes"]))

    def test_locations_are_in_the_functions(self):
        where = self.mod.locations()
        patterns, above = self.mod.component_rules()
        self.assertIn("abci", above)
        self.assertNotIn("risk", above)
        located = [r for r in self.rows if r["exchange_locations"]]
        self.assertGreater(len(located), 80)
        for start, whole, _, data in self.mod.scan([int(r["start"], 16) for r in located]):
            row = next(r for r in located if int(r["start"], 16) == start)
            found = {where[x] for x in data if x in where}
            self.assertTrue(whole)
            self.assertEqual(" ".join(sorted(p.split("/src/")[-1] + ":" + str(n) for p, n, _ in found
                                             if self.mod.component_of(p, patterns) == "exchange")),
                             row["exchange_locations"], row["start"])

    def test_other_component_rows(self):
        shared = {"exchange.rs:607", "impl_abstraction.rs:279", "impl_outcome.rs:355", "impl_trading.rs:401",
                  "stake_requirement.rs:5"}
        other = [r for r in self.rows if r["state"] == "other-location-specific"]
        self.assertEqual(len(other), 13)
        for row in other:
            self.assertTrue(set(row["exchange_locations"].split()) <= {"exchange/" + x for x in shared}, row["start"])
            owners = {x.split()[0] for x in row["other_specific_locations"].split("; ")}
            self.assertEqual(len(owners), 1, row["start"])
            self.assertNotIn("exchange", owners)
        for row in self.rows:
            if row["state"] != "other-location-specific":
                self.assertEqual(row["other_specific_locations"], "", row["start"])

    def test_candidate_specific_owners(self):
        with (PACKET / "candidates.tsv").open() as f:
            rows = list(csv.DictReader(f, delimiter="\t"))
        named = [r for r in rows if r["specific_location_owners"]]
        self.assertEqual(len(named), 9)
        self.assertTrue(all("exchange" not in r["specific_location_owners"].split() for r in named))

    def test_candidates_proved_elsewhere(self):
        with (PACKET / "candidates.tsv").open() as f:
            rows = list(csv.DictReader(f, delimiter="\t"))
        proved = [r for r in rows if r["proved_owner"]]
        self.assertEqual(len(proved), 11)
        self.assertEqual(sum(int(r["bytes"]) for r in proved), 72090)
        self.assertTrue(all(not r["proved_owner"].startswith("component:exchange ") for r in proved))

    def test_next_element_specializations(self):
        with (PACKET / "candidates.tsv").open() as f:
            rows = list(csv.DictReader(f, delimiter="	"))
        marked = [r for r in rows if r["dependency_specialization"]]
        self.assertEqual(len(marked), 0)
        for row in rows:
            self.assertEqual(bool(row["dependency_specialization"]), self.mod.next_element_like(int(row["start"], 16)),
                             row["start"])
        windows = {w["start"]: w for w in load_registry(ROOT)["windows"] if w.get("target") == "node115"}
        for start in (0x18BB8B0, 0x3041E40, 0x488F670):
            self.assertTrue(self.mod.next_element_like(start))
            self.assertEqual(windows[start]["dependency"], "vendored-crates")

    def test_derived_exchange_visitors(self):
        rows = [r for r in self.rows if r["state"] == "owned-derived-visitor"]
        self.assertEqual(sorted(r["start"] for r in rows),
                         ["0x1850600", "0x1d7f620", "0x2fd7260", "0x3efb050", "0x4827e70"])
        self.assertEqual(sum(int(r["bytes"]) for r in rows), 338954)
        for row in rows:
            self.assertIn("struct Exchange with 59 elements", row["type_owner_evidence"])

    def test_shared_message_rule(self):
        rows = [r for r in self.rows if r["state"] == "owned-shared-message"]
        self.assertEqual(len(rows), 9)
        self.assertEqual(sum(int(r["bytes"]) for r in rows), 20251)
        for row in rows:
            self.assertIn("0x7bb293 \x27question limit exceeded", row["type_owner_evidence"])
            self.assertIn("also in 0x3c08a60", row["type_owner_evidence"])
        self.assertNotIn("0x37bb4f0", set(r["start"] for r in rows))

    def test_domain_message_rule(self):
        rows = [r for r in self.rows if r["state"] == "owned-domain-message"]
        self.assertEqual(sorted(r["start"] for r in rows),
                         ["0x2c5be90", "0x3c098e0", "0x3c0a790", "0x448d7b0", "0x448df70", "0x448e3b0", "0x448e890",
                          "0x448ec10", "0x55d46f0", "0x55d5540"])
        self.assertEqual(sum(int(r["bytes"]) for r in rows), 17895)
        for row in rows:
            evidence = row["type_owner_evidence"].lower()
            self.assertTrue(any(w in evidence for w in ("question", "outcome", "template")), row["start"])
        state = {r["start"]: r["state"] for r in self.rows}
        self.assertEqual(state["0x369a480"], "owned-caller-evidence")

    def test_caller_evidence_rule(self):
        rows = [r for r in self.rows if r["state"] == "owned-caller-evidence"]
        self.assertEqual(len(rows), 111)
        self.assertEqual(sum(int(r["bytes"]) for r in rows), 238235)
        for row in rows:
            self.assertEqual(row["registry"], "uncompared", row["start"])
            self.assertTrue(row["type_owner_evidence"].startswith("caller-evidence: "), row["start"])
            self.assertNotIn("assertion failed", row["type_owner_evidence"], row["start"])
        state = {r["start"]: r["state"] for r in self.rows}
        self.assertEqual(state["0x28b02b0"], "owned-caller-evidence")
        self.assertNotIn("0x2cac4d0", state)
        windows = {w["start"]: w for w in load_registry(ROOT)["windows"] if w.get("target") == "node115"}
        self.assertEqual(windows[0x2CAC4D0]["component"], "foundation")
        with (PACKET / "candidates.tsv").open() as f:
            left = list(csv.DictReader(f, delimiter="	"))
        decision = {r["start"]: r["decision"] for r in left}
        self.assertNotIn("0x52a7fc0", decision)
        self.assertEqual(state["0x52a7fc0"], "owned-reviewed-window")
        self.assertEqual(set(decision.values()), {"dependency-generic", "other-component", "closure-of-caller"})
        generic = [r for r in left if r["decision"] == "dependency-generic"]
        self.assertEqual((len(generic), sum(int(r["bytes"]) for r in generic)), (52, 47231))

    def test_open_rows_by_callers(self):
        rows = [r for r in self.rows if r["state"] == "owned-open-callers"]
        self.assertEqual(sorted(r["start"] for r in rows),
                         ["0x2c21ec0", "0x2c5bac0", "0x2c5d4b0", "0x55d7010", "0x55d8810"])
        for row in rows:
            self.assertTrue(row["exchange_locations"], row["start"])
        self.assertEqual(sum(1 for r in self.rows if r["state"] == "open-location-shared-line"), 0)

    def test_generic_instance_rule(self):
        rows = [r for r in self.rows if r["state"] == "owned-generic-instance"]
        self.assertEqual(len(rows), 12)
        self.assertEqual(sum(int(r["bytes"]) for r in rows), 20804)
        for row in rows:
            self.assertEqual(row["exchange_locations"], "exchange/impl_abstraction.rs:279", row["start"])
            self.assertIn("first call 0x2a8a770, after the line 0x2a88380, 14 instances, 23 callers",
                          row["type_owner_evidence"], row["start"])
        self.assertEqual(min(r["start"] for r in rows), "0x2c2cf50")
        with (PACKET / "candidates.tsv").open() as f:
            closures = [r for r in csv.DictReader(f, delimiter="	") if r["decision"] == "closure-of-caller"]
        self.assertEqual(sorted(r["start"] for r in closures),
                         ["0x2c36af0", "0x2c3cb80", "0x2c3cf30", "0x2c3e8b0", "0x2c3edb0", "0x2c41710"])
        state = {r["start"]: r["state"] for r in self.rows}
        self.assertEqual(state["0x22e8390"], "owned-caller-evidence")

    def test_copy_instance_rule(self):
        rows = [r for r in self.rows if r["state"] == "owned-copy-instance"]
        self.assertEqual(sorted(r["start"] for r in rows), ["0x2c6a640", "0x55f7090"])
        self.assertEqual(sorted(int(r["bytes"]) for r in rows), [1834] * 2)
        state = dict((r["start"], r["state"]) for r in self.rows)
        for start in ("0x2c6b3b0", "0x55f7e00", "0x55f8b70", "0x55f9290"):
            self.assertEqual(state[start], "owned-reviewed-window", start)
        where = self.mod.locations()
        for row in rows:
            self.assertEqual(row["exchange_locations"], "exchange/impl_trading.rs:401", row["start"])
            self.assertIn("first call 0x1562120, after the line 0x1680c10, 9 callers", row["type_owner_evidence"])
            tokens = self.mod.call_tokens(int(row["start"], 16), where)
            line = next(t for t in tokens if not isinstance(t, int) and t[0].endswith("impl_trading.rs"))
            self.assertEqual(next(t for t in tokens if isinstance(t, int)), 0x1562120, row["start"])
            self.assertEqual(next(t for t in tokens[tokens.index(line) + 1:] if isinstance(t, int)), 0x1680C10)

    def test_caller_chain_rule(self):
        rows = {r["start"]: r for r in self.rows if r["state"] == "other-caller-chain"}
        self.assertEqual(sorted(rows), ["0x4fcb590", "0x5af2180", "0x5af3990"])
        self.assertTrue(rows["0x5af2180"]["type_owner_evidence"].startswith("caller chain risk: "))
        self.assertTrue(rows["0x5af3990"]["type_owner_evidence"].startswith("caller chain risk: "))
        self.assertEqual(rows["0x4fcb590"]["type_owner_evidence"], "caller chain node-runtime: 0x5a6e1e0:node-runtime")
        windows = {w["start"]: w for w in load_registry(ROOT)["windows"] if w.get("target") == "node115"}
        for start in (0x5AF0760, 0x5AF1060, 0x5AF0BE0, 0x5AF14E0):
            self.assertEqual(windows[start]["component"], "risk")

    def test_boundary_rule(self):
        with (PACKET / "boundary.tsv").open() as f:
            rows = list(csv.DictReader(f, delimiter="\t"))
        listed = {r["start"] for r in self.rows}
        with (PACKET / "candidates.tsv").open() as f:
            listed |= {r["start"] for r in csv.DictReader(f, delimiter="\t")}
        owned = {r["start"] for r in self.rows if r["state"].startswith("owned")}
        self.assertEqual(len(rows), 123)
        for row in rows:
            self.assertNotIn(row["start"], listed)
            self.assertTrue(set(row["owned_callees"].split()) <= owned, row["start"])
            self.assertEqual(row["decision"] == "open", not row["caller_chain"], row["start"])
            self.assertNotEqual(row["decision"], "exchange")
        decision = {r["start"]: r["decision"] for r in rows}
        for start in ("0x5561980", "0x55650b0", "0x2c28f20"):
            self.assertEqual(decision[start], "action-dispatch")
        left = [r for r in rows if r["decision"] == "open"]
        self.assertEqual((len(left), sum(int(r["bytes"]) for r in left)), (43, 165251))

    def test_boundary_own_evidence_rule(self):
        with (PACKET / "boundary.tsv").open() as f:
            rows = {r["start"]: r for r in csv.DictReader(f, delimiter="	")}
        with gzip.open(PACKET.parent / "RE-001-node115-function-owners/owners.tsv.gz", "rt") as f:
            owners = {r["start_va"]: r for r in csv.DictReader(f, delimiter="	")}
        expected = {"0x28cd7a0": "action-wire", "0x538cd30": "action-wire", "0x5397b50": "action-wire",
                    "0x2c62820": "l1-shared", "0x55e16d0": "l1-shared", "0x5491190": "l1-shared",
                    "0x2bb52a0": "l1-shared", "0x2bb98a0": "l1-shared", "0x548ebd0": "l1-shared"}
        decided = {s: r["decision"] for s, r in rows.items()
                   if r["caller_chain"].startswith(("specific Locations", "proved owner", "callers "))}
        self.assertEqual(decided, expected)
        for start, component in expected.items():
            if rows[start]["caller_chain"].startswith("proved owner"):
                self.assertEqual((owners[start]["class"], owners[start]["owner"]), ("proved", "component:" + component))
            else:
                self.assertEqual(rows[start]["caller_chain"], "specific Locations action-wire")

    def test_progress_denominator(self):
        owned = [r for r in self.rows if r["state"].startswith("owned")]
        self.assertEqual((len(owned), sum(int(r["bytes"]) for r in owned)), (1337, 3104028))
        row = json.loads((ROOT / "research/progress.json").read_text())["components"]["exchange"]
        self.assertEqual(row["total_function_windows"], len(owned))
        self.assertFalse(row["gates"]["identity"])
        patterns, _ = self.mod.component_rules()
        with (PACKET / "boundary.tsv").open() as f:
            left = [r for r in csv.DictReader(f, delimiter=chr(9)) if r["decision"] == "open"]
        self.assertEqual(len(left), 43)
        where = self.mod.locations()
        for start, whole, _, data in self.mod.scan([int(r["start"], 16) for r in left]):
            self.assertTrue(whole)
            owners = set(self.mod.component_of(where[x][0], patterns) for x in data if x in where)
            self.assertNotIn("exchange", owners, hex(start))

    def test_corrected_owners(self):
        windows = {w["start"]: w for w in load_registry(ROOT)["windows"] if w.get("target") == "node115"}
        for start in (0x2C58C70, 0x2C71250, 0x560FA10, 0x560FF80, 0x2C77640):
            self.assertEqual(windows[start]["component"], "exchange")
            self.assertFalse(windows[start].get("dependency"))


if __name__ == "__main__":
    unittest.main()
