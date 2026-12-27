"""Offline operand and negative controls for the #115 digest vote inserts."""
import copy
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-i3914-digest-vote-pair-115"
spec = importlib.util.spec_from_file_location("digest_vote_pair", PACKET / "verify.py")
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)


class VoteInsertPair(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.t = v.uc.load_target()
        cls.raw = [cls.t.body(k, 6121) for k in v.TWINS]
        cls.body = (PACKET / "insert.bin").read_bytes()
        cls.doc = json.loads((PACKET / "records.json").read_bytes())
        cls.fields = cls.doc["compiler"]["fields"]

    def test_recompute(self):
        self.assertEqual(v.report(self.t, self.body, self.fields, self.doc["controls"]), self.doc)
        self.assertEqual([r["calls"] for r in self.doc["targets"]], [44, 44])
        self.assertEqual(len(self.doc["references"]["distinct"]), 5)
        self.assertEqual(len(self.doc["references"]["shared"]), 43)
        self.assertEqual(self.doc["compiler"]["slots"]["payload"], 0x300)
        for row in self.doc["targets"]:
            self.assertEqual(row["slots"]["payload"], 0x2f0)
            self.assertEqual([s["count"] for s in row["shapes"]], [361, 361])

    def test_signer_paths(self):
        # Change the tag offset, key and address sources, 12-byte suffix,
        # and the two destinations used by the common copy.
        for body, compiled in [(self.body, True), *[(b, False) for b in self.raw]]:
            code = v.decode(body)
            for pc in (0x44, 0x64, 0x9f, 0x18c, 0x4d1, 0x4dc, 0x4e4, 0x1f4, 0x1ff):
                changed = bytearray(body)
                changed[pc + code[pc].disp_offset] ^= 1
                with self.assertRaisesRegex(ValueError, "operand"):
                    v.signer(v.decode(bytes(changed)), compiled)

    def test_changed_private_callee(self):
        for n in (0, 1):
            for pc in v.VARIABLE:
                changed = list(self.raw)
                part = bytearray(changed[n])
                part[pc + 1] ^= 1
                changed[n] = bytes(part)
                with self.assertRaisesRegex(ValueError, "private destinations"):
                    v.twins(changed)

    def test_unrelated_difference(self):
        bad = bytearray(self.raw[0])
        bad[0xd] ^= 1
        with self.assertRaisesRegex(ValueError, "twin instruction"):
            v.twins([bytes(bad), self.raw[1]])

    def test_swapped_map_inserts(self):
        fields = copy.deepcopy(self.fields)
        a, b = [r for r in fields if r[0] in (0x11ef, 0x123e)]
        a[3], b[3] = b[3], a[3]
        with self.assertRaisesRegex(ValueError, "call role"):
            v.check_calls(v.decode(self.body), fields)

    def test_branch_threshold(self):
        for pc in (0x1020, 0x15ab, 0x16a4):
            bad = bytearray(self.body)
            bad[pc + v.decode(self.body)[pc].imm_offset] ^= 1
            with self.assertRaisesRegex(ValueError, "operand"):
                v.report(self.t, bytes(bad), self.fields, self.doc["controls"])

    def test_relocation(self):
        for index, value in ((1, 9), (2, 0)):
            fields = copy.deepcopy(self.fields)
            next(r for r in fields if r[0] == 0x779)[index] = value
            with self.assertRaisesRegex(ValueError, "relocation format|call opcode"):
                v.check_calls(v.decode(self.body), fields)

    def test_searches(self):
        doc = json.loads((PACKET / "searches.json").read_bytes())
        info, placed = v.searches(self.t, self.body, self.fields, doc["definitions"])
        self.assertEqual(json.loads(json.dumps(info)), doc)
        self.assertEqual(placed, (PACKET / "placed.bin").read_bytes())
        self.assertEqual([r["size"] for r in info["records"]], [311, 509, 509, 455])
        self.assertEqual(info["slot"], 0x64dfb50)
        for r in info["records"]:
            start, off, size = r["start"], r["source_offset"], r["size"]
            self.assertEqual(placed[off:off+size], self.t.body(start, size))

    def test_search_slot_and_coverage(self):
        doc = json.loads((PACKET / "searches.json").read_bytes())
        for r in doc["records"][1:]:
            definition = doc["definitions"][r["symbol"]]
            wrong = v.place_search(r["start"], definition, doc["slot"] + 8)
            self.assertNotEqual(wrong, self.t.body(r["start"], r["size"]))
            for index in range(5):
                incomplete = copy.deepcopy(definition)
                incomplete["fields"].pop(index)
                with self.assertRaisesRegex(ValueError, "search coverage"):
                    v.place_search(r["start"], incomplete, doc["slot"])

    def test_redirected_search(self):
        definitions = json.loads((PACKET / "searches.json").read_bytes())["definitions"]
        wrong = copy.deepcopy(self.fields)
        for r in wrong:
            if r[0] in (0x5d9, 0x113e):
                r[3] = next(x[3] for x in self.fields if x[0] == 0xa5b)
        with self.assertRaisesRegex(ValueError, "placed search"):
            v.searches(self.t, self.body, wrong, definitions)

    def test_search_registry(self):
        import byte_progress
        windows = byte_progress.load_registry(ROOT)["windows"]
        for va in (0x24c6b60, 0x24c98a0):
            item, = [w for w in windows if w["target"] == "node115" and w["start"] == va]
            prior = item["prior_candidate"]
            self.assertEqual(item["dependency"], "rust-alloc")
            self.assertEqual(item["id"], prior["id"])
            self.assertEqual(item["source"]["body_sha256"], prior["target_body_sha256"])
            self.assertNotIn("relocations", item)
            self.assertIn("relocations", prior)

    def test_clone_links(self):
        data = json.loads((PACKET / "clones.json").read_bytes())
        doc, blob = v.place_clones(self.t, self.body, self.fields, data["definitions"])
        self.assertEqual(json.loads(json.dumps(doc)), data)
        self.assertEqual(blob, (PACKET / "clones.bin").read_bytes())
        self.assertEqual([r["after"] - r["before"] for r in doc["records"]], [8, 8, 4])
        for r in doc["records"]:
            for at, dest in r["placed"]:
                start = r["source_offset"] + at
                disp = int.from_bytes(blob[start:start+4], "little", signed=True)
                self.assertEqual(r["start"] + at + 4 + disp, dest)
                self.assertNotIn(at, [ref["offset"] for ref in r["relocations"]])

    def test_clone_identity(self):
        data = json.loads((PACKET / "clones.json").read_bytes())
        for r in data["records"]:
            bad = copy.deepcopy(data["definitions"])
            field = next(f for f in bad[r["symbol"]]["fields"] if f[0] == r["placed"][0][0])
            field[3] += "_wrong"
            with self.assertRaisesRegex(ValueError, "recursive call count|distinct reserve symbols"):
                v.place_clones(self.t, self.body, self.fields, bad)

    def test_clone_registry(self):
        import byte_progress
        windows = byte_progress.load_registry(ROOT)["windows"]
        data = json.loads((PACKET / "clones.json").read_bytes())
        for i, r in enumerate(data["records"]):
            row, = [w for w in windows if w["target"] == "node115" and w["start"] == r["start"]]
            # Wave 1 filled the remaining fields after the digest tracker comparison.
            wave = "research/work-items/RE-002-i11390-rust-alloc-relocations-wave1"
            if row["evidence"] == wave + "/comparison.json":
                import hashlib
                source = row["source"]
                self.assertEqual(source["path"], wave + "/placed.bin")
                offset, length = source["offset"], source["length"]
                raw = (ROOT / source["path"]).read_bytes()[offset:offset+length]
                self.assertEqual(len(raw), row["end"] - row["start"])
                self.assertEqual(hashlib.sha256(raw).hexdigest(), source["body_sha256"])
                self.assertEqual(source["body_sha256"], row["target_body_sha256"])
                prior = row["prior_candidate"]
                for key in ("id", "target", "component", "dependency", "start", "end", "target_body_sha256"):
                    self.assertEqual(row[key], prior[key])
                row = prior
            self.assertEqual(row["prior_candidate"]["source"]["body_sha256"], r["prior_sha256"])
            self.assertEqual(row["source"]["body_sha256"], r["source_body_sha256"])
            self.assertEqual(row["relocations"]["pointer"], ["records", i, "relocations"])
            self.assertEqual(row["dependency"], "rust-alloc")

    def test_history(self):
        import byte_progress
        from hashlib import sha256
        placed = v.history(self.t)
        self.assertEqual(placed, (PACKET / "history.bin").read_bytes())
        row, = [w for w in byte_progress.load_registry(ROOT)["windows"]
                if w["target"] == "node115" and w["start"] == 0x2376960]
        self.assertEqual(row["source"]["body_sha256"], sha256(placed).hexdigest())
        self.assertEqual(row["dependency"], "rust-alloc")
        self.assertEqual(row["component"], "abci")
        self.assertNotIn("relocations", row)
        self.assertEqual(row["prior_candidate"]["relocations"]["pointer"], ["records", 61, "relocations"])

    def test_history_witness(self):
        from unittest.mock import Mock
        t = Mock(wraps=self.t, fdes=self.t.fdes)
        for off, diagnostic in ((101, "history target"), (295, "history prior placement")):
            def change(va, size):
                b = bytearray(self.t.body(va, size))
                if va == 0x2366E20:
                    b[off] ^= 1
                return bytes(b)
            t.body.side_effect = change
            with self.assertRaisesRegex(ValueError, diagnostic):
                v.history(t)

    def test_traversal(self):
        raw = (PACKET / "traversal.bin").read_bytes()
        info = json.loads((PACKET / "traversal.json").read_bytes())
        report, linked = v.compare_traversal(self.t, raw, info["fields"], info["unwind"])
        self.assertEqual(report, info)
        self.assertEqual(linked, (PACKET / "linked.bin").read_bytes())
        for i, body in enumerate(self.raw):
            placed = linked[i*6121:(i+1)*6121]
            self.assertEqual(placed, body)
            self.assertEqual(info["records"][i]["differences"], [])
            self.assertEqual(len(info["records"][i]["destinations"]), 48)

    def test_digest_first(self):
        raw = (PACKET / "traversal.bin").read_bytes()
        control = (PACKET / "digest-first.bin").read_bytes()
        info = json.loads((PACKET / "traversal.json").read_bytes())
        v.check_control(raw, control)
        with self.assertRaisesRegex(ValueError, "digest-first branch"):
            v.check_control(raw, raw)
        with self.assertRaisesRegex(ValueError, "traversal difference"):
            v.compare_traversal(self.t, control, info["fields"], info["unwind"])

    def test_traversal_controls(self):
        raw = bytearray((PACKET / "traversal.bin").read_bytes())
        info = json.loads((PACKET / "traversal.json").read_bytes())
        fields, frame = info["fields"], info["unwind"]
        with self.assertRaisesRegex(ValueError, "extent"):
            v.compare_traversal(self.t, raw[:-2], fields, frame)
        with self.assertRaisesRegex(ValueError, "field types"):
            v.compare_traversal(self.t, raw, fields[1:], frame)
        with self.assertRaisesRegex(ValueError, "frame lsda"):
            v.compare_traversal(self.t, raw, fields, dict(frame, lsda=""))
        raw[0x178b] ^= 1
        with self.assertRaisesRegex(ValueError, "traversal difference"):
            v.compare_traversal(self.t, raw, fields, frame)

    def test_registry(self):
        import byte_progress
        windows = byte_progress.load_registry(ROOT)["windows"]
        for row in self.doc["targets"]:
            item, = [w for w in windows if w["target"] == "node115"
                     and w["start"] < row["end"] and row["start"] < w["end"]]
            self.assertEqual(item["component"], "l1-shared")
            self.assertEqual(item["target_body_sha256"], row["sha256"])
            info = json.loads((PACKET / "traversal.json").read_bytes())
            record, = [r for r in info["records"] if r["start"] == row["start"]]
            self.assertEqual(item["source"]["body_sha256"], record["placed_sha256"])
            self.assertEqual(item["source"]["offset"], record["source_offset"])
            self.assertEqual(item["source"]["length"], 6121)
            self.assertEqual(item.get("comparison_mode", "offset-aligned"), "offset-aligned")
            self.assertNotIn("relocations", item)
