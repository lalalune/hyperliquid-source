"""Controls for the #115 deployment and template decoder comparisons (issue #3929)."""
import copy
import hashlib
import json
from pathlib import Path
import runpy
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-node115-deps-wave-deployments"


class DeploymentTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.m = runpy.run_path(str(PACKET / "census.py"))
        cls.doc = json.loads((PACKET / "census.json").read_bytes())
        cls.blob = (PACKET / "bodies.bin").read_bytes()

    def rejects(self, doc, blob=None):
        with self.assertRaises(ValueError):
            self.m["verify"](doc, self.blob if blob is None else blob)

    def test_records_and_repeated_shapes(self):
        totals = self.m["verify"](self.doc, self.blob)
        self.assertGreaterEqual(totals["fdes"], 42)
        rows = {r["start"]: r for r in self.doc["records"]}
        for start, size, copies, name in (
                (0x20560D0, 8409, 3, "struct RegisterTemplateArgs with 4 elements"),
                (0x21C8B10, 7578, 2, "struct variant SpotDeployAction::RegisterHyperliquidity with 5 elements"),
                (0x2134E20, 4149, 2, "struct variant SetBole::RateLimit with 7 elements"),
                (0x21971E0, 3689, 3, "struct variant GossipPriorityGasAuctionChange::EnableAndRestart with 2 elements")):
            same = [r for r in rows.values() if r["source_body_sha256"] == rows[start]["source_body_sha256"]]
            self.assertEqual((rows[start]["end"] - start, len(same)), (size, copies))
            for r in same:
                self.assertEqual(r["target_names"], [name])

    def test_name_or_scope_change(self):
        for edit in (lambda r: r.update(target_names=["struct Other with 4 elements"]),
                     lambda r: r.update(target_names=[])):
            changed = copy.deepcopy(self.doc)
            edit(next(r for r in changed["records"] if r["target_names"]))
            self.rejects(changed)

    def test_changed_instruction_extent_or_mask(self):
        row = self.doc["records"][0]
        masked = {f["offset"] + i for f in row["relocations"] for i in range(4)}
        literal = next(i for i in range(row["end"] - row["start"]) if i not in masked)
        blob = bytearray(self.blob)
        blob[row["source_offset"] + literal] ^= 1
        changed = copy.deepcopy(self.doc)
        changed["bodies_sha256"] = hashlib.sha256(blob).hexdigest()
        n = row["end"] - row["start"]
        for r in changed["records"]:
            if r["source_offset"] == row["source_offset"]:
                r["source_body_sha256"] = hashlib.sha256(blob[r["source_offset"]:r["source_offset"] + n]).hexdigest()
        self.rejects(changed, bytes(blob))
        for edit in (lambda r: r.update(end=r["end"] - 1), lambda r: r["relocations"].pop(),
                     lambda r: r["relocations"][0].update(offset=r["relocations"][0]["offset"] + 1),
                     lambda r: r.update(raw_equal_bytes=r["raw_equal_bytes"] + 1)):
            changed = copy.deepcopy(self.doc)
            edit(next(r for r in changed["records"] if r["relocations"]))
            self.rejects(changed)
        changed = copy.deepcopy(self.doc)
        changed["records"].insert(1, changed["records"][0])
        self.rejects(changed)

    def test_only_dependency_symbols_are_credited(self):
        owner = self.m["owner"]
        for symbol, crate in (
                ("_ZN10serde_core2de7Visitor8visit_u817h0E", "serde_core"),
                ("_ZN9rmp_serde6decode7any_num17h0E", "rmp-serde"),
                ("_ZN59_$LT$$RF$mut$u20$A$u20$as$u20$serde_core..de..SeqAccess$GT$12next_element17h0E", "serde_core"),
                ("_ZN86_$LT$core..marker..PhantomData$LT$T$GT$$u20$as$u20$serde_core..de..DeserializeSeed$GT$"
                 "11deserialize17h0E", "serde_core"),
                ("_ZN73_$LT$deps_requests..types..H256$u20$as$u20$serde_core..de..Deserialize$GT$11deserialize17h0E",
                 None),
                ("_ZN4core3ptr52drop_in_place$LT$serde_core..private..content..Content$GT$17h0E", None),
                ("_ZN3std6thread5local17LocalKey$LT$T$GT$4with17h0E", None), ("main", None)):
            self.assertEqual(owner(symbol), crate, symbol)
        for r, w in zip(self.doc["records"], self.m["windows"](self.doc), strict=True):
            self.assertNotIn("deps_requests", r["symbol"])
            self.assertEqual(w["dependency"], "rust-alloc" if r["crate"] == "alloc" else "vendored-crates")
        changed = copy.deepcopy(self.doc)
        changed["records"][0]["symbol"] = "main"
        self.rejects(changed)

    def test_first_party_location_is_rejected(self):
        data, text, locations, _, shift = self.m["image"]()
        check = self.m["helper"]["check_location_proof"]
        for r in self.doc["records"]:
            for f in r["relocations"]:
                p = r["start"] + f["offset"]
                va = p + int.from_bytes(data[p + shift:p + shift + 4], "little", signed=True) - f["addend"]
                if f["kind"] == 2 and va in locations:
                    self.assertIsNotNone(check(data, text, locations, r["start"], r["relocations"]))
                    poisoned = dict(locations)
                    poisoned[va] = "/home/ubuntu/hl/code_Mainnet/l1/src/exchange.rs:42"
                    self.assertIsNone(check(data, text, poisoned, r["start"], r["relocations"]))
                    return
        self.skipTest("no panic location among the matched functions")

    def test_registry_rows(self):
        self.m["sys"].path.insert(0, str(ROOT / "tools"))
        self.m["sys"].path.insert(0, str(ROOT / "research/work-items/RE-001-node115-function-owners"))
        from byte_progress import load_registry
        from moved import restore
        # Compare under the owners the packet was built with: RE-001-node115-function-owners
        # moved some of these windows later and logged each move in moved-windows.tsv.
        live = {w["id"]: w for w in restore(load_registry(ROOT)["windows"])}
        # RE-002-node115-data-objects/relabels.tsv records owner corrections made after the build.
        import csv
        with (ROOT / "research/work-items/RE-002-node115-data-objects/relabels.tsv").open() as table:
            changes = {r["window"]: r for r in csv.DictReader(table, delimiter="\t")}
        rows = [w for w in self.m["windows"](self.doc) if w["id"] in live]
        self.assertGreater(len(rows), 0)
        for w in rows:
            actual = live[w["id"]]
            for key in ("start", "end", "target_body_sha256"):
                self.assertEqual(actual[key], w[key])
            change = changes.get(w["id"])
            if change:
                self.assertEqual((change["old_component"], change["old_dependency"]), (w["component"], w["dependency"]))
                self.assertEqual((actual["component"], actual.get("dependency")),
                                 (change["component"], change["dependency"] or None))
            else:
                self.assertEqual((actual["component"], actual.get("dependency")), (w["component"], w["dependency"]))


if __name__ == "__main__":
    unittest.main()
