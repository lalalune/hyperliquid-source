"""Static controls for the two owning L1Map merge instances on node #115."""
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
import runpy
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-i11364-unwind-sweep-foundation-absorb"
probe = runpy.run_path(str(PACKET / "replay.py"))


class Absorb(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = probe["uc"].load_target()
        cls.original = json.loads((PACKET / "records.json").read_bytes())

    def setUp(self):
        self.doc = deepcopy(self.original)

    def replay(self):
        return probe["compare"](self.doc, self.image)

    def test_full_registration(self):
        code, ledger = self.replay()
        self.assertEqual(ledger, (PACKET / "results.tsv").read_text())
        self.assertEqual([line.split()[0] for line in ledger.splitlines()[1:]],
                         ["26dcb60", "2cf8f20", "2de2350", "4d52b60"])
        self.assertEqual(code, (PACKET / "placed.bin").read_bytes())
        shard = ROOT / "research/byte-windows/foundation-absorb-2cf8f20.json"
        item, = json.loads(shard.read_bytes())["windows"]
        self.assertEqual((item["start"], item["end"]), (0x2CF8F20, 0x2CF9C20))
        self.assertEqual(sha256(code).hexdigest(), item["target_body_sha256"])
        for model, raw_equal in (("rows", 3191), ("retained", 3071)):
            row = self.doc[model]
            raw = bytes.fromhex(row["body"])
            linked = self.image.body(row["start"], len(raw))
            self.assertEqual(sum(a == b for a, b in zip(raw, linked, strict=True)), raw_equal)
            self.assertEqual(len(row["relocations"]), 35)

    def test_all_field_addends(self):
        for k in ("rows", "retained"):
            for j in range(35):
                trial = deepcopy(self.doc[k])
                trial["addends"][j] = 0
                with self.subTest(k=k, j=j), self.assertRaisesRegex(ValueError, "field binding"):
                    probe["place"](trial, self.image, trial["start"])

    def test_wrong_symbol_and_repeat(self):
        row = self.doc["rows"]
        row["names"][0] = row["names"][1]
        with self.assertRaisesRegex(ValueError, "field binding"):
            probe["place"](row, self.image, row["start"])
        row = self.doc["retained"]
        row["names"][6] += ".other"
        with self.assertRaisesRegex(ValueError, "repeated symbol"):
            probe["place"](row, self.image, row["start"])

    def test_shifted_field(self):
        row = self.doc["rows"]
        row["relocations"][0][0] += 1
        with self.assertRaisesRegex(ValueError, "instruction"):
            self.replay()

    def test_replaced_capacity_load(self):
        row = self.doc["rows"]
        body = bytearray.fromhex(row["body"])
        body[0xAB5] ^= 1
        row["body"] = body.hex()
        with self.assertRaisesRegex(ValueError, "placed bytes"):
            self.replay()

    def test_both_bounds_paths(self):
        for k in ("rows", "retained"):
            for i in (1, 3):
                row = deepcopy(self.doc[k])
                row["data"][i][-1] = b"other/path".hex()
                with self.subTest(k=k, i=i), self.assertRaisesRegex(ValueError, "object bounds"):
                    probe["place"](row, self.image, row["start"])

    def test_reject_silent_cfa_trimming(self):
        self.doc["direct"]["frame"] = self.doc["retained"]["frame"]
        self.doc["direct"]["record"] = self.doc["retained"]["record"]
        with self.assertRaisesRegex(ValueError, "control padding"):
            self.replay()

    def test_helper_ownership(self):
        self.doc["helpers"][0]["symbol"] = self.doc["helpers"][1]["symbol"]
        with self.assertRaisesRegex(ValueError, "helper binding"):
            self.replay()

    def test_unresolved_helpers_remain_short(self):
        for index in (4, 5):
            self.doc = deepcopy(self.original)
            self.doc["helpers"][index]["body"] += "00"
            with self.subTest(index=index), self.assertRaisesRegex(ValueError, "short helper"):
                self.replay()

    def test_lsda_tail(self):
        row = self.doc["rows"]
        row["frame"]["lsda"] = row["frame"]["lsda"][:-2] + "ab"
        shared = probe["shared"]
        row["record"] = shared["ledger"].frame_digest(shared["decode"](row["frame"]))
        with self.assertRaisesRegex(ValueError, "frame differs"):
            self.replay()


class Evidence(unittest.TestCase):
    def test_manifest(self):
        manifest = PACKET / "MANIFEST.sha256"
        expected = sorted(f"{sha256(p.read_bytes()).hexdigest()}  {p.name}"
                          for p in sorted(PACKET.iterdir()) if p.is_file() and p != manifest)
        self.assertEqual(manifest.read_text().splitlines(), expected)


if __name__ == "__main__":
    unittest.main()
