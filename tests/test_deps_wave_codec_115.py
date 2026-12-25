"""Controls for the #115 JSON and MessagePack codec comparisons (issue #3929)."""
import copy
import hashlib
import json
from pathlib import Path
import runpy
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-node115-deps-wave-codec"


class CodecTests(unittest.TestCase):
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
        self.assertEqual((totals["fdes"], totals["bytes"], totals["raw_equal_bytes"]), (420, 67134, 59851))
        rows = {r["start"]: r for r in self.doc["records"]}
        for start, size, copies, name in (
                (0x510BE20, 3151, 2, "Content$u20$as$u20$serde_core..ser..Serialize"),
                (0x5106BF0, 3429, 1, "Content$u20$as$u20$serde_core..ser..Serialize"),
                (0x579C450, 140, 33, "newtype_variant_seed")):
            same = [r for r in rows.values() if r["source_body_sha256"] == rows[start]["source_body_sha256"]]
            self.assertEqual((rows[start]["end"] - start, len(same)), (size, copies))
            self.assertIn(name, rows[start]["symbol"])

    def test_peer_result_drops(self):
        """#11364: the three drops that tail-call 0x3f3b450 are named after the Peer tuple of decode.rs."""
        rows = {r["start"]: r for r in self.doc["records"]}
        peer = "Result$LT$$LP$alloc..string..String$C$alloc..string..String$C$core..option..Option"
        for start in (0x3F1B650, 0x3F219A0, 0x3F25BD0):
            self.assertIn(peer, rows[start]["symbol"])
            self.assertEqual((rows[start]["end"] - start, rows[start]["crate"]), (123, "serde_json"))
        self.assertEqual(self.m["PEER"][0], {0x3F1B650, 0x3F219A0, 0x3F25BD0})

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
        self.assertIsNone(owner("_ZN4core3ptr99drop_in_place$LT$codec_decode..types..Flat$LT$serde_core..X$GT$$GT$17h0E"))
        self.assertIsNone(owner("_ZN3rmp6encode14write_ext_meta17h0E"))
        self.assertEqual(owner("_ZN102_$LT$$RF$mut$u20$rmp_serde..encode..Serializer$LT$W$C$C$GT$$u20$as$u20$X$GT$1y17h0E"),
                         "rmp_serde")
        self.assertIsNone(owner("_ZN4core3ptr42drop_in_place$LT$alloc..string..String$GT$17h0E"))
        self.assertIsNone(owner("main"))
        self.assertTrue(all("codec_" not in r["symbol"] for r in self.doc["records"]))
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
            for key in ("start", "end", "target_body_sha256", "dependency", "component"):
                self.assertEqual(actual[key], w[key])


if __name__ == "__main__":
    unittest.main()
