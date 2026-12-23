"""Controls for the #115 Alloy type codec comparisons (issue #3929)."""
import copy
import hashlib
import json
from pathlib import Path
import runpy
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-node115-deps-wave-alloy-serde"


# These visit_seq bodies read the first-party TxEip*Wire types, so they moved to evm
# (RE-011-node115-evm-function-ownership). The byte comparison is unchanged.
MOVED_TO_EVM = {
    "node115-deps-wave-alloy-serde-2f82070",
    "node115-deps-wave-alloy-serde-2f82960",
    "node115-deps-wave-alloy-serde-2f82f90",
    "node115-deps-wave-alloy-serde-2f834e0",
    "node115-deps-wave-alloy-serde-47d4f60",
    "node115-deps-wave-alloy-serde-47d5850",
    "node115-deps-wave-alloy-serde-47d5e80",
    "node115-deps-wave-alloy-serde-47d63d0",
    # 9a21d771d0 (#3918): TxEip2930/4844/7702 wire serializers belong to evm.
    "node115-deps-wave-alloy-serde-44ed9b0",
    "node115-deps-wave-alloy-serde-44ee450",
    "node115-deps-wave-alloy-serde-44eeb50",
}


class AlloySerdeTests(unittest.TestCase):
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
        self.assertEqual((totals["fdes"], totals["bytes"], totals["raw_equal_bytes"]), (647, 326552, 302793))
        rows = {r["start"]: r for r in self.doc["records"]}
        for start, size, copies, name in (
                (0x18F1A60, 7732, 3, "any_inner"), (0x1BE6A00, 6411, 3, "any_inner"),
                (0x1952500, 5836, 3, "any_inner"), (0x26E32C0, 3833, 1, "BlockId"),
                (0x1F49800, 2976, 1, "deserialize_struct")):
            same = [r for r in rows.values() if r["source_body_sha256"] == rows[start]["source_body_sha256"]]
            self.assertEqual((rows[start]["end"] - start, len(same)), (size, copies))
            self.assertIn(name, rows[start]["symbol"])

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
            edit(changed["records"][0])
            self.rejects(changed)
        changed = copy.deepcopy(self.doc)
        changed["records"].insert(1, changed["records"][0])
        self.rejects(changed)

    def test_only_dependency_symbols_are_credited(self):
        owner = self.m["owner"]
        for symbol, crate in (
                ("main", None),
                ("_ZN16deps_alloy_serde6decode3run17h0E", None),
                ("_ZN70_$LT$alloc..vec..Vec$LT$T$C$A$GT$$u20$as$u20$core..ops..drop..Drop$GT$4drop17h0E", None),
                ("_ZN4core3ptr42drop_in_place$LT$alloc..string..String$GT$17h0E", None),
                ("_ZN4core3ptr99drop_in_place$LT$deps_alloy_serde..tail..Tail$LT$alloy_eips..X$GT$$GT$17h0E", None),
                ("_ZN3std4sync4once4Once15call_once_force17h0E", None),
                ("_ZN4core3ptr69drop_in_place$LT$alloy_consensus..transaction..eip4844..TxEip4844$GT$17h0E", "alloy_consensus"),
                ("_ZN9rmp_serde6decode7any_num17h0E", "rmp_serde"),
                ("_ZN3rmp6encode4uint10write_uint17h0E", "rmp"),
                ("_ZN5ruint7support5serde17h0E", "ruint"),
                ("_ZN289_$LT$$LT$alloy_consensus..transaction..legacy.._..X$GT$1y17h0E", "alloy_consensus"),
                ("_ZN98_$LT$$RF$mut$u20$serde_json..de..Deserializer$LT$R$GT$$u20$as$u20$X$GT$1y17h0E", "serde_json")):
            self.assertEqual(owner(symbol), crate, symbol)
        self.assertTrue(all("deps_alloy" not in r["symbol"] for r in self.doc["records"]))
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
        from byte_progress import load_registry
        live = {w["id"]: w for w in load_registry(ROOT)["windows"]}
        rows = [w for w in self.m["windows"](self.doc) if w["id"] in live]
        self.assertGreater(len(rows), 0)
        for w in rows:
            actual = live[w["id"]]
            keys = ("start", "end", "target_body_sha256", "dependency", "component")
            if w["id"] in MOVED_TO_EVM:
                keys = keys[:3]
                self.assertEqual((actual["component"], actual.get("dependency")), ("evm", None))
            for key in keys:
                self.assertEqual(actual[key], w[key])
        self.assertTrue(MOVED_TO_EVM <= set(w["id"] for w in rows))


if __name__ == "__main__":
    unittest.main()
