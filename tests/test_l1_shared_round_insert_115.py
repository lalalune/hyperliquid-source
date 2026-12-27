"""Offline #3914 round insertion checks."""
import copy
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-001-i3914-round-insert-115"
spec = importlib.util.spec_from_file_location("round_insert", PKT / "verify.py")
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)


class RoundInsert(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.target = v.uc.load_target()
        cls.raw = (PKT / "insert.bin").read_bytes()
        cls.helpers = json.loads((PKT / "helpers.json").read_bytes())
        cls.doc = json.loads((PKT / "records.json").read_bytes())

    def test_replay(self):
        data, placed = v.report(self.target, self.raw, self.doc["fields"], self.helpers, self.doc["control"])
        self.assertEqual(data, self.doc)
        self.assertEqual(placed, (PKT / "placed.bin").read_bytes())
        self.assertEqual([r["gain"] for r in data["records"]], [4, 20, 30])

    def test_comparator_slot(self):
        for name, helper in self.helpers.items():
            if len(helper["body"]) not in (634, 1550):
                continue
            count = len(helper["fields"])
            start = 0x1d655e0 if count == 1 else 0x24cce40
            raw, wrong = v.search(helper, start, count, self.doc["memcmp"]+8)
            self.assertNotEqual(wrong, self.target.body(start, len(raw)))
            bad = copy.deepcopy(helper)
            bad["fields"][0][3] = "other"
            with self.assertRaisesRegex(ValueError, "memcmp relocations"):
                v.search(bad, start, count, self.doc["memcmp"])

    def test_wrong_iterator(self):
        _, wrong = v.collector(0x238db80)
        right = self.target.body(v.HISTORY, 834)
        diff = {i for i, (a, b) in enumerate(zip(wrong, right, strict=True)) if a != b}
        self.assertTrue(diff & set(range(101, 105)))
        self.assertTrue(diff & set(range(564, 568)))
        self.assertFalse(diff - set(range(101, 105)) - set(range(564, 568)))

    def test_redirected_search(self):
        native = bytearray(self.target.body(v.START, 5216))
        native[0x5f1] ^= 1
        with self.assertRaisesRegex(ValueError, "role"):
            v.calls(native, self.raw, self.doc["fields"])

    def test_paired_replay(self):
        v.verify_match(self.target, False)
        report = json.loads((PKT / "matched.json").read_bytes())
        self.assertEqual(report["before"], 5051)
        self.assertEqual(len(report["destinations"]), 43)
        self.assertEqual(sum(r["equal_outside_fields"] for r in
                             report["audit"]["comparisons"].values()), 14)
        different = {addr for addr, r in report["audit"]["comparisons"].items()
                     if not r["equal_outside_fields"]}
        self.assertEqual(different, {"0x2385d50", "0x238db80", "0x24214d0", "0x24231d0"})
        self.assertEqual(bytes.fromhex(report["frame"]["cfa"]), self.target.frame(v.START)["cfa"])
        self.assertEqual(self.target.body(v.START, 5216), (PKT / "linked.bin").read_bytes())

    def test_pair_controls(self):
        raw = (PKT / "paired.bin").read_bytes()
        control = (PKT / "replace.bin").read_bytes()
        r = json.loads((PKT / "matched.json").read_bytes())
        def place(body=raw, fields=r["fields"], frame=r["frame"], locations=r["locations"], other=control):
            return v.place_pair(self.target, body, fields, frame, locations, other)
        with self.assertRaisesRegex(ValueError, "paired extent"):
            place(raw[:-1])
        with self.assertRaisesRegex(ValueError, "schedule control"):
            place(other=raw)
        with self.assertRaisesRegex(ValueError, "paired structure"):
            place(fields=r["fields"][1:])
        with self.assertRaisesRegex(ValueError, "paired CFA"):
            place(frame=dict(r["frame"], cfa=r["frame"]["cfa"]+"00"))
        with self.assertRaisesRegex(ValueError, "paired lsda"):
            place(frame=dict(r["frame"], lsda=""))
        wrong = copy.deepcopy(r["locations"])
        wrong["5078"][1] += 1
        with self.assertRaisesRegex(ValueError, "panic location"):
            place(locations=wrong)
        changed, other = bytearray(raw), bytearray(control)
        changed[13] ^= 1
        other[13] ^= 1
        with self.assertRaisesRegex(ValueError, "non-relocation difference"):
            place(changed, other=other)
        bad = copy.deepcopy(r["fields"])
        bad[1] = bad[0]
        with self.assertRaisesRegex(ValueError, "paired overlap"):
            place(fields=bad)

    def test_registry(self):
        import byte_progress
        rows = {r["start"]: r for r in byte_progress.load_registry(ROOT)["windows"] if r["target"] == "node115"}
        caller = rows[v.START]
        self.assertEqual(caller["source"]["length"], 5216)
        self.assertEqual(caller["source"]["body_sha256"], v.sha((PKT / "linked.bin").read_bytes()))
        self.assertEqual(caller["source"]["body_sha256"], caller["target_body_sha256"])
        self.assertNotIn("relocations", caller)
        caller = caller["prior_candidate"]
        self.assertEqual(caller["comparison_mode"], "extent-mismatch")
        self.assertEqual(caller["source"]["length"], len(self.raw))
        self.assertNotEqual(len(self.raw), caller["end"]-v.START)
        for rec in self.doc["records"]:
            row = rows[rec["start"]]
            self.assertEqual(row["dependency"], "rust-alloc")
            self.assertEqual(row["source"]["body_sha256"], rec["after"])
            prior = row["prior_candidate"]
            if rec["start"] in (0x1d655e0, 0x24cce40):
                # Wave 1 and this build independently placed the same two searches.
                wave = "research/work-items/RE-002-i11390-rust-alloc-relocations-wave1"
                self.assertEqual(prior["source"]["path"], wave + "/placed.bin")
                for key in ("id", "target", "component", "dependency", "start", "end", "target_body_sha256"):
                    self.assertEqual(prior[key], row[key])
                src = prior["source"]
                raw = (ROOT / src["path"]).read_bytes()
                self.assertEqual(src["body_sha256"], rec["after"])
                self.assertEqual(v.sha(raw[src["offset"]:src["offset"]+src["length"]]), rec["after"])
                prior = prior["prior_candidate"]
            self.assertEqual(prior["source"]["body_sha256"], rec["before"])
            self.assertNotIn("relocations", row)

    def test_cleanup(self):
        record = json.loads((PKT / "cleanup.json").read_bytes())
        evidence, placed = v.replay_cleanup(self.target, self.raw, self.doc["fields"], record["definitions"])
        self.assertEqual(evidence, record)
        self.assertEqual(placed, (PKT / "cleanup.bin").read_bytes())
        self.assertEqual([r["confirmed"] for r in record["records"]], [4, 8])
        self.assertEqual(len(record["gap"]["node"]["pads"]), 12)
        self.assertEqual(record["gap"]["before_cleanup"] + record["gap"]["within_cleanup"],
                         len(self.raw) - len(self.target.body(v.START, 5216)))

    def test_cleanup_symbol(self):
        data = json.loads((PKT / "cleanup.json").read_bytes())["definitions"]
        pair, = [row for key, row in data.items() if "6Agreed" in key]
        pair["fields"][4][3] = "wrong"
        with self.assertRaisesRegex(ValueError, "cleanup symbol"):
            v.replay_cleanup(self.target, self.raw, self.doc["fields"], data)

    def test_unwind_reassignment(self):
        sites = json.loads((PKT / "cleanup.json").read_bytes())["definitions"]["sites"]
        for site in sites:
            if site[2] == 0x1429:
                site[2] = 0x142b
        with self.assertRaisesRegex(ValueError, "call-site groups"):
            v.check_gap(self.target.body(v.START, 5216), self.raw, self.target.frame(v.START)["sites"], sites)

    def test_iterator_site(self):
        peer = bytearray(self.target.body(0x2385d50, 534))
        prior = bytearray(self.target.body(0x238db80, 555))
        prior[528:532] = prior[543:547] = bytes(4)
        self.assertEqual(v.iterator(peer, prior), self.target.body(0x238db80, 555))
        peer[507+6] ^= 1
        with self.assertRaisesRegex(ValueError, "panic path"):
            v.iterator(peer, prior)

    def test_cleanup_registry(self):
        import byte_progress
        rows = {r["start"]: r for r in byte_progress.load_registry(ROOT)["windows"] if r["target"] == "node115"}
        for rec in json.loads((PKT / "cleanup.json").read_bytes())["records"]:
            row = rows[rec["start"]]
            self.assertEqual(row["source"]["body_sha256"], rec["after"])
            self.assertEqual(row["prior_candidate"]["source"]["body_sha256"], rec["before"])
            self.assertNotIn("relocations", row)

    def test_local_claim(self):
        record = json.loads((PKT / "local.json").read_bytes())
        raw = (PKT / "local.bin").read_bytes()
        native, linked = self.target.body(v.START, 5216), self.target.frame(v.START)["sites"]
        compare = lambda body, fields, sites: v.check_local(native, linked, body, fields, sites)
        self.assertEqual(compare(raw, record["fields"], record["sites"]), record)
        self.assertEqual((record["cleanup_size"], record["non_relocation_bytes"]), (81, 228))
        for off, diagnostic in ((0x13fe+1, "suffix mismatch"), (0x133f-17, "stack differences")):
            bad = bytearray(raw)
            bad[off] ^= 1
            with self.assertRaisesRegex(ValueError, diagnostic):
                compare(bad, record["fields"], record["sites"])
        with self.assertRaisesRegex(ValueError, "suffix coverage"):
            compare(raw, record["fields"][:-1], record["sites"])

    def test_local_landing_pad(self):
        record = json.loads((PKT / "local.json").read_bytes())
        raw = (PKT / "local.bin").read_bytes()
        for site in record["sites"]:
            if site[2]:
                site[2] += 1
        with self.assertRaisesRegex(ValueError, "local pad alignment"):
            v.check_local(self.target.body(v.START, 5216), self.target.frame(v.START)["sites"],
                          raw, record["fields"], record["sites"])

    def test_borrowed_claim(self):
        result = json.loads((PKT / "borrow.json").read_bytes())
        raw = (PKT / "borrow.bin").read_bytes()
        replay = v.compare_borrow(self.target.body(v.START, 5216), self.target.frame(v.START)["sites"],
                                    raw, result["fields"], result["sites"])
        self.assertEqual(replay, result)
        self.assertEqual(result["equal_instructions"] + result["jumps"] + len(result["operands"]), 1018)
        self.assertEqual(sum(size for _, size in result["node_nops"]) -
                         sum(size for _, size in result["compiler_nops"]), 23)
        self.assertEqual(5216-len(raw), 23 + 27)

    def test_borrowed_claim_corruption(self):
        result = json.loads((PKT / "borrow.json").read_bytes())
        raw = (PKT / "borrow.bin").read_bytes()
        native = self.target.body(v.START, 5216)
        linked = self.target.frame(v.START)["sites"]
        for offset, reason in ((0x144, "signer or schedule block"), (0x121f, "signer or schedule block"),
                               (0x88e, "signer or schedule block"), (0x60, "branch destination"),
                               (0x0d, "fixed bytes")):
            bad = bytearray(raw)
            bad[offset] ^= 1
            with self.subTest(offset=offset), self.assertRaisesRegex(ValueError, reason):
                v.compare_borrow(native, linked, bad, result["fields"], result["sites"])
        sites = copy.deepcopy(result["sites"])
        for site in sites:
            if site[2]:
                site[2] += 1
        with self.assertRaisesRegex(ValueError, "borrow landing pads"):
            v.compare_borrow(native, linked, raw, result["fields"], sites)

    def test_typed_helpers(self):
        v.verify_supplement(self.target, False)
        report = json.loads((PKT / "supplement.json").read_bytes())
        self.assertEqual(sum(r["fixed"] for r in report["observations"]), 1832)
        self.assertEqual(sum(r["length"] for r in report["observations"]), 1904)

    def test_typed_helper_controls(self):
        primary = json.loads((PKT / "matched.json").read_bytes())
        original = json.loads((PKT / "supplement.json").read_bytes())["cases"]
        for group in ("iterators", "entries"):
            for index in range(2):
                cases = copy.deepcopy(original)
                item = cases[group][index]
                item["name"] += "_wrong"
                with self.assertRaisesRegex(ValueError, "typed helper"):
                    v.supplemental(self.target, primary, cases)
                cases = copy.deepcopy(original)
                item = cases[group][index]
                item["unwind"]["cfa"] += "00"
                with self.assertRaisesRegex(ValueError, "helper unwind"):
                    v.supplemental(self.target, primary, cases)
                cases = copy.deepcopy(original)
                item = cases[group][index]
                body = bytearray.fromhex(item["body"])
                body[0] ^= 1
                item["body"] = body.hex()
                with self.assertRaisesRegex(ValueError, "helper fixed bytes"):
                    v.supplemental(self.target, primary, cases)

    def test_typed_locations(self):
        primary = json.loads((PKT / "matched.json").read_bytes())
        cases = json.loads((PKT / "supplement.json").read_bytes())["cases"]
        cases["iterators"][0]["locations"][0][-1] += 1
        with self.assertRaisesRegex(ValueError, "iterator locations"):
            v.supplemental(self.target, primary, cases)
        cases["iterators"][0]["locations"][0][-1] -= 1
        cases["entries"][1]["data"][0] = "wrong"
        with self.assertRaisesRegex(ValueError, "bounds message"):
            v.supplemental(self.target, primary, cases)
