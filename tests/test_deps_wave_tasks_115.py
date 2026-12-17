"""Controls for the #115 tokio task harness comparisons (issue #3929)."""
import copy
import hashlib
import json
from pathlib import Path
import runpy
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-node115-deps-wave-tasks"


class TaskTests(unittest.TestCase):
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
        self.assertEqual((totals["fdes"], totals["bytes"], totals["raw_equal_bytes"]), (174, 121966, 103685))
        rows = {r["start"]: r for r in self.doc["records"]}
        for start, size, copies, name in (
                (0x2B19A80, 513, 4, "drop_join_handle_slow"), (0x2B2E4C0, 411, 4, "shutdown"),
                (0x2B225D0, 1419, 1, "poll"), (0x2B357C0, 792, 2, "complete")):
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

    def test_thread_local_relaxation_is_named_and_exact(self):
        i, j = next((i, j) for i, r in enumerate(self.doc["records"])
                    for j, f in enumerate(r["relocations"]) if f["kind"] == 22)
        self.assertEqual(self.doc["records"][i]["relocations"][j]["relaxation"], "gottpoff-ie-le")
        changed = copy.deepcopy(self.doc)
        del changed["records"][i]["relocations"][j]["relaxation"]
        self.rejects(changed)
        row = self.doc["records"][i]
        at = row["source_offset"] + row["relocations"][j]["offset"] - 2
        blob = bytearray(self.blob)
        blob[at] ^= 8
        changed = copy.deepcopy(self.doc)
        changed["bodies_sha256"] = hashlib.sha256(blob).hexdigest()
        for r in changed["records"]:
            end = r["source_offset"] + r["end"] - r["start"]
            r["source_body_sha256"] = hashlib.sha256(blob[r["source_offset"]:end]).hexdigest()
        self.rejects(changed, bytes(blob))

    def test_only_dependency_symbols_are_credited(self):
        owner = self.m["owner"]
        self.assertIsNone(owner("_ZN4core3ptr99drop_in_place$LT$tokio..runtime..X$LT$deps_tasks..Y$GT$$GT$17h0E"))
        self.assertIsNone(owner("_ZN3std6thread5local17LocalKey$LT$T$GT$4with17h0E"))
        self.assertEqual(owner("_ZN5tokio7runtime4task3raw4poll17h0E"), "tokio")
        self.assertTrue(all(w["dependency"] == "vendored-crates" for w in self.m["windows"](self.doc)))
        self.assertIsNone(owner("_ZN4core3ptr42drop_in_place$LT$alloc..string..String$GT$17h0E"))
        self.assertIsNone(owner("main"))
        self.assertTrue(all("deps_tasks" not in r["symbol"] for r in self.doc["records"]))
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

    def test_replaced_rows_were_unmatched_and_stay_archived(self):
        old = {w["id"]: w for w in json.loads((PACKET / "previous.json").read_bytes())["rows"]}
        rows = [w for w in self.m["windows"](self.doc) if "prior_candidate" in w]
        self.assertEqual((len(rows), sum(w["end"] - w["start"] for w in rows)), (53, 35307))
        shift = self.m["image"]()[4]
        data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        for w in rows:
            prior = old.pop(w["id"])
            for key in ("start", "end", "target_body_sha256"):
                self.assertEqual(prior[key], w[key])
            src = prior["source"]
            body = (ROOT / src["path"]).read_bytes()[src["offset"]:src["offset"] + src["length"]]
            rels = json.loads((ROOT / prior["relocations"]["path"]).read_bytes()) if prior["relocations"] else []
            for key in prior["relocations"]["pointer"] if prior["relocations"] else ():
                rels = rels[key]
            res = self.m["compare"](body, data[w["start"] + shift:w["end"] + shift], rels)
            self.assertFalse(res["relocation_qualified"])
        self.assertFalse(old)
        changed = copy.deepcopy(self.doc)
        row = next(r for r in changed["records"] if not r["id"].startswith(self.m["PREFIX"]))
        row["id"] = f"{self.m['PREFIX']}{row['start']:x}"
        self.rejects(changed)

    def test_registry_rows(self):
        self.m["sys"].path.insert(0, str(ROOT / "tools"))
        from byte_progress import load_registry
        live = {w["id"]: w for w in load_registry(ROOT)["windows"]}
        rows = [w for w in self.m["windows"](self.doc) if w["id"] in live]
        self.assertGreater(len(rows), 0)
        for w in rows:
            actual = live[w["id"]]
            for key in ("start", "end", "target_body_sha256", "dependency", "component"):
                self.assertEqual(actual[key], w[key])


if __name__ == "__main__":
    unittest.main()
