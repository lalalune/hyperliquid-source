"""RE-009 #3923. Three whole ABCI status functions, with independent placement checks."""
from copy import deepcopy
import importlib.util
import json
from pathlib import Path
import unittest

PACKET = (Path(__file__).resolve().parents[1] /
          "research/work-items/RE-009-node115-abci-action-status")
SPEC = importlib.util.spec_from_file_location("action_status_proof", PACKET / "verify.py")
proof = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(proof)


class ActionStatus115(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.doc = json.loads((PACKET / "records.json").read_bytes())
        cls.raw = (PACKET / "bodies.bin").read_bytes()
        cls.controls = (PACKET / "controls.bin").read_bytes()
        cls.models = proof.stored(cls.doc, cls.raw)
        cls.node = proof.load_node()
        cls.native = {va: proof.fde_body(cls.node, va) for va in cls.models}
        cls.fields = {va: proof.operands(va, b) for va, b in cls.native.items()}

    @classmethod
    def tearDownClass(cls):
        del cls.node

    def test_complete_fdes_and_shard(self):
        raw, doc, shard = proof.evidence(self.node, self.models, self.controls, deepcopy(self.doc["controls"]))
        self.assertEqual(raw, self.raw)
        self.assertEqual(doc, self.doc)
        live_shard = json.loads(proof.SHARD.read_text(encoding='utf-8'))
        self.assertEqual(live_shard["schema_version"], shard["schema_version"])
        self.assertEqual(len(live_shard["windows"]), len(shard["windows"]))
        for live_w, want_w in zip(live_shard["windows"], shard["windows"]):
            cur = live_w
            while cur != want_w and "prior_candidate" in cur:
                cur = cur["prior_candidate"]
            self.assertEqual(cur, want_w)
            self.assertEqual((live_w["start"], live_w["end"], live_w["target_body_sha256"]),
                             (want_w["start"], want_w["end"], want_w["target_body_sha256"]))
        rows = doc["records"]
        self.assertEqual([r["start"] for r in rows], [0x22ec9b0, 0x54848e0, 0x54851a0])
        self.assertEqual([r["instructions"] for r in rows], [437, 455, 455])
        self.assertEqual([len(r["relocations"]) for r in rows], [26, 27, 27])
        self.assertEqual([r["comparison"]["raw_equal_bytes"] for r in rows], [2017, 2137, 2137])
        self.assertEqual([r["comparison"]["equal_non_relocation_bytes"] for r in rows],
                         [2004, 2131, 2131])

    def test_every_byte_and_extent(self):
        for va, (code, obj) in self.models.items():
            target = bytearray(self.native[va])
            fields = self.fields[va]
            for i in range(len(target)):
                target[i] ^= 1
                with self.assertRaisesRegex(ValueError, "placed text"):
                    proof.compare_model(va, code, obj, target, fields)
                target[i] ^= 1
            with self.assertRaisesRegex(ValueError, "native extent"):
                proof.compare_model(va, code, obj, target[:-1], fields)
            with self.assertRaisesRegex(ValueError, "object extent"):
                proof.compare_model(va, code[:-1], obj, target, fields)

    def test_relocation_ownership_and_destinations(self):
        for va, (code, obj) in self.models.items():
            fields = self.fields[va]
            for i, row in enumerate(obj["relocations"]):
                for key in ("kind", "width", "offset", "addend"):
                    bad = deepcopy(obj)
                    bad["relocations"][i][key] += 1
                    with self.assertRaisesRegex(ValueError, "field metadata"):
                        proof.place(va, code, bad, fields)
                bad = deepcopy(obj)
                bad["symbols"][i] = "unrelated_symbol"
                with self.assertRaisesRegex(ValueError, "symbol"):
                    proof.place(va, code, bad, fields)

                # The mask alone misses a changed call or data destination.
                damaged = bytearray(self.native[va])
                damaged[row["offset"]] ^= 1
                self.assertTrue(proof.compare(code, damaged, obj["relocations"])["relocation_qualified"])
                with self.assertRaisesRegex(ValueError, "native destination"):
                    proof.place(va, code, obj, proof.operands(va, damaged))

            bad = deepcopy(obj)
            bad["relocations"].pop()
            with self.assertRaisesRegex(ValueError, "field count"):
                proof.place(va, code, bad, fields)
        # Same extent and same masks. The state offsets must still differ.
        code, obj = self.models[proof.EXPANDED]
        with self.assertRaisesRegex(ValueError, "placed text"):
            proof.compare_model(proof.COMPACT, code, obj, self.native[proof.COMPACT],
                                self.fields[proof.COMPACT])

    def test_unwind_and_local_data(self):
        for row in self.doc["records"]:
            obj = self.models[row["start"]][1]
            for key in ("cie", "cfa", "lsda", "lsda_section"):
                bad = deepcopy(obj["frame"])
                bad[key] = bad[key][:-2] + "ff"
                with self.assertRaisesRegex(ValueError, "unwind"):
                    proof.check_frame(bad, row["native_unwind"])
            for key in ("range", "personality"):
                bad = dict(obj["frame"], **{key: 0})
                with self.assertRaisesRegex(ValueError, "unwind"):
                    proof.check_frame(bad, row["native_unwind"])
            for i in range(3):
                bad = deepcopy(obj)
                bad["data"][i]["raw"] = bad["data"][i]["raw"][:-2] + "ff"
                with self.assertRaisesRegex(ValueError, "diagnostic data"):
                    proof.diagnostics(self.node, row["start"], bad)
            bad = deepcopy(obj)
            bad["data"][1]["links"][1]["offset"] = 16
            with self.assertRaisesRegex(ValueError, "data RELA"):
                proof.diagnostics(self.node, row["start"], bad)
            bad = deepcopy(obj)
            bad["data"][2]["links"][0]["path"] = "unrelated.rs"
            with self.assertRaisesRegex(ValueError, "location source"):
                proof.diagnostics(self.node, row["start"], bad)

    def test_got_and_negative_objects(self):
        for slot in proof.GOT:
            old = self.node.slots[slot]
            try:
                self.node.slots[slot] = "0x0"
                with self.assertRaisesRegex(ValueError, "GOT"):
                    proof.bindings(self.node)
            finally:
                self.node.slots[slot] = old
        rows = self.doc["controls"]
        self.assertEqual(len(rows), 6)
        self.assertTrue(all(not r["comparison"]["relocation_qualified"] for r in rows))
        self.assertEqual(sum(r["comparison"].get("reason") == "unequal extent" for r in rows), 1)
        for row in rows:
            bad = bytearray(self.controls)
            bad[row["offset"]] ^= 1
            with self.assertRaisesRegex(ValueError, "source control bytes"):
                proof.check_controls(self.node, bad, deepcopy(rows))


if __name__ == "__main__":
    unittest.main()
