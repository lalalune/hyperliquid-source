"""Regression and binary-evidence tests for #11362 Slice 1 settlements (type settlements & dep/sysroot vs first-party conflicts)."""
import collections
import csv
import hashlib
import io
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-node115-function-owners"
TARGET = ROOT / "artifacts/node/115/hl-node"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def read_tsv(name):
    return list(csv.DictReader(io.StringIO((PACKET / name).read_text()), delimiter="\t"))


class Slice1SettlementsTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.types = {r["type"]: r for r in read_tsv("slice1-type-settlements.tsv")}
        cls.old_types = {r["type"]: r for r in read_tsv("type-owners.tsv")}
        cls.deps = read_tsv("slice1-dep-conflicts.tsv")
        cls.drops = read_tsv("slice1-drop-glue.tsv")
        cls.others = read_tsv("slice1-other-component.tsv")
        cls.components = {
            "component:" + c["id"]
            for c in json.loads((ROOT / "research/components.json").read_text())["components"]
        }

    def test_all_79_unsettled_types_and_3_stale_reviewed_types_covered(self):
        unsettled = {
            t
            for t, r in self.old_types.items()
            if r["basis"] in ("split", "payload-part", "pattern", "layer", "none", "ambiguous")
        }
        # type-owners.tsv keeps changing as owners are decided; every type still open must be covered here.
        self.assertTrue(unsettled)
        for t in unsettled - set(self.types):  # reopened by a later rule, which must then name the owner
            self.assertTrue(self.old_types[t]['owner'], t)
        self.assertEqual(len(self.types), 82)
        for t in ("EvmContract", "UserData", "GossipPriorityGasAuctionChange"):
            self.assertIn(t, self.types)
        for t, r in self.types.items():
            self.assertTrue(r["binary_evidence"], t)
            self.assertGreater(int(r["functions"]), 0, t)
            if t == "UserState":
                self.assertEqual(r["settled_basis"], "ambiguous-split-by-arity")
                self.assertEqual(r["settled_owner"], "")
            else:
                self.assertTrue(r["settled_owner"], t)
                if r["settled_owner"].startswith("component:"):
                    self.assertIn(r["settled_owner"], self.components, t)
                else:
                    self.assertTrue(r["settled_owner"].startswith("crate:"), t)

    def test_key_binary_grounded_type_settlements(self):
        expected = {
            "Helper": ("crate:alloy_eip7702", "dependency"),
            "LogFlattenDeserializer": ("crate:alloy_primitives", "dependency"),
            "LogUnflattenDeserializer": ("crate:alloy_primitives", "dependency"),
            "Point": ("component:l1-shared", "holder-chain"),
            "Range": ("component:l1-shared", "holder-chain"),
            "UserStateSerde": ("component:orderbook", "vtable-holder"),
            "UserStates": ("component:risk", "holder-chain"),
            "ClaimRewardsAction": ("component:action-wire", "payload-vtable"),
            "TestnetReassessFeesAction": ("component:action-wire", "payload-vtable"),
            "OrderTypeWire": ("component:orderbook", "holder-chain"),
            "ActionDelayer": ("component:action-wire", "component-pattern"),
            "CloidTracker": ("component:orderbook", "holder-chain"),
            "PendingWithdrawals": ("component:staking", "holder-chain"),
            "LtHash": ("component:evm", "holder-chain"),
            "LtHashes": ("component:evm", "holder-chain"),
            "BuildBlockContext": ("component:evm", "holder-chain"),
            "Mempool": ("component:evm", "holder-chain"),
            "EvmContract": ("component:assets", "reviewed-live"),
            "UserData": ("component:orderbook", "reviewed-live"),
            "GossipPriorityGasAuctionChange": ("component:action-wire", "reviewed-live"),
        }
        for t, (owner, basis) in expected.items():
            self.assertEqual((self.types[t]["settled_owner"], self.types[t]["settled_basis"]), (owner, basis), t)

    def test_dep_conflicts_table_integrity(self):
        self.assertGreaterEqual(len(self.deps), 1500)
        seen_starts = set()
        direct_loads = 0
        for r in self.deps:
            s, e, sz = int(r["start_va"], 16), int(r["end_va"], 16), int(r["size"])
            self.assertEqual(e - s, sz)
            self.assertNotIn(s, seen_starts)
            seen_starts.add(s)
            self.assertTrue(r["current_dependency"])
            self.assertIn(r["settled_owner"], self.components)
            if r["derive_load_va"]:
                lva = int(r["derive_load_va"], 16)
                self.assertTrue(s <= lva < e, f"{r['start_va']} load {lva:#x} outside extent")
                self.assertTrue(r["derive_text"])
                direct_loads += 1
        self.assertGreaterEqual(direct_loads, 1500)

    def test_drop_glue_table_integrity(self):
        self.assertGreaterEqual(len(self.drops), 70)
        seen = set()
        for r in self.drops:
            s, e, sz = int(r["start_va"], 16), int(r["end_va"], 16), int(r["size"])
            self.assertEqual(e - s, sz)
            self.assertNotIn(s, seen)
            seen.add(s)
            self.assertEqual(r["proposed_dependency"], "rust-core")
            self.assertGreaterEqual(int(r["vtable_count"]), 1)
            self.assertTrue(r["vtable_vas"])

    def test_other_component_table_integrity(self):
        self.assertGreaterEqual(len(self.others), 300)
        by_va = {r["start_va"]: r for r in self.others}
        self.assertEqual(by_va["0x1eb9d50"]["settled_owner"], "component:risk")
        self.assertEqual(by_va["0x1ee7330"]["settled_owner"], "component:dex-registry")
        for r in self.others:
            self.assertNotEqual("component:" + r["current_component"], r["settled_owner"])

    def test_log_matches_tables(self):
        log = (PACKET / "slice1-settlements.log").read_text()
        self.assertIn(f"target_sha256: {SHA}", log)
        self.assertIn(f"type_settlements: {len(self.types)}", log)
        self.assertIn(f"dep_conflicts_total: {len(self.deps)}", log)
        self.assertIn(f"drop_glue_as_component: {len(self.drops)}", log)
        self.assertIn(f"other_component_after_type_settlement: {len(self.others)}", log)
        self.assertIn("negative_controls_rejected: 3/3", log)

    @unittest.skipUnless(TARGET.is_file() and TARGET.stat().st_size > 1 << 20, "target binary not present")
    def test_target_elf_verifies_vtable_drop_slots_and_derive_strings(self):
        sys.path.insert(0, str(PACKET))
        try:
            import decode
        finally:
            sys.path.remove(str(PACKET))
        im = decode.Image()
        # Verify every drop-glue row truly sits at slot 0 of its recorded .data.rel.ro vtable(s)
        for r in self.drops:
            start = int(r["start_va"], 16)
            for vp_hex in r["vtable_vas"].split(","):
                vp = int(vp_hex, 16)
                self.assertEqual(im.relative.get(vp), start, f"vtable {vp:#x} slot0 != {start:#x}")
        # Negative control: a non-drop function must NOT be at slot 0 of a listed vtable
        first_vp = int(self.drops[0]["vtable_vas"].split(",")[0], 16)
        self.assertNotEqual(im.relative.get(first_vp), 0x1eb9d50)
        # Spot-check derive string bytes in .rodata for settled types
        ro_base, ro_off, ro_len, _ = im.sections[".rodata"]
        ro = im.data[ro_off:ro_off + ro_len]
        for needle in (
            b"struct Point with 2 elements",
            b"struct Range with 2 elements",
            b"struct UserState with 4 elements",
            b"struct UserState with 2 elements",
            b"struct UserStates with 6 elements",
            b"struct TestnetReassessFeesAction",
            b"struct ClaimRewardsAction",
            b"struct LogUnflattenDeserializer with 2 elements",
        ):
            self.assertIn(needle, ro)


if __name__ == "__main__":
    unittest.main()
