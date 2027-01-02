"""Controls for the #115 alloy-sol-types tail_words window 0x37be710 (issue #3923)."""
import copy
import json
from pathlib import Path
import runpy
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-009-i3923-alloy-sol-tail-words-115"


class AlloySolTailWordsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.m = runpy.run_path(str(PACKET / "check.py"))
        cls.image = cls.m["Image"]()
        cls.doc = json.loads((PACKET / "records.json").read_text(encoding='utf-8'))
        cls.body = bytes.fromhex((ROOT / cls.m["PROOF"]).read_text(encoding='utf-8').strip())

    def rejects(self, doc=None, body=None):
        with self.assertRaises(ValueError):
            self.m["measure"](self.image, doc or self.doc, self.body if body is None else body)

    def edited(self, edit):
        doc = copy.deepcopy(self.doc)
        edit(doc["records"][0])
        return doc

    def test_stored_record(self):
        tot = self.m["measure"](self.image, self.doc, self.body)
        self.assertEqual(tot, dict(bytes=126, raw_equal_bytes=102, relocation_bytes=24, non_relocation_bytes=102,
                                   equal_non_relocation_bytes=102))

    def test_changed_instruction(self):
        import hashlib
        body = bytearray(self.body)
        body[6] ^= 1
        doc = self.edited(lambda r: r.update(source_body_sha256=hashlib.sha256(body).hexdigest()))
        self.rejects(doc, bytes(body))

    def test_changed_extent_mask_or_count(self):
        for edit in (lambda r: r.update(end=r["end"] - 1), lambda r: r["relocations"].pop(),
                     lambda r: r["relocations"][0].update(offset=r["relocations"][0]["offset"] + 1),
                     lambda r: r["relocations"][1].update(addend=0),
                     lambda r: r.update(raw_equal_bytes=r["raw_equal_bytes"] + 1)):
            self.rejects(self.edited(edit))

    def test_panic_location_is_checked(self):
        for part, value in ((0, "src/abi/encoder.rs"), (1, 703), (2, 2)):
            self.rejects(self.edited(lambda r: r["relocations"][0]["location"].__setitem__(part, value)))

    def test_registered_as_dependency(self):
        shard = json.loads((ROOT / "research/byte-windows/abci-p02-alloy-sol.json").read_text(encoding='utf-8'))
        (w,) = shard["windows"]
        self.assertEqual((w["start"], w["end"], w["component"], w["dependency"]),
                         (0x37be710, 0x37be78e, "foundation", "vendored-crates"))
        self.assertEqual(w["source"]["path"], self.m["PROOF"])


if __name__ == "__main__":
    unittest.main()
