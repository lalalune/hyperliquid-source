"""RE-010 #3924. Placed action-dispatch windows re-registered with unplaced compiler bodies and declared relocations."""
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / "research/work-items/RE-010-node115-unplaced-relocations"
SPEC = importlib.util.spec_from_file_location("unplaced_relocations_115", HERE / "build.py")
b = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(b)


class UnplacedRelocations(unittest.TestCase):
    @unittest.skipUnless(b.NODE.exists(), "node #115 not installed")
    def test_reproduces(self):
        b.main([])

    def test_windows_point_at_unplaced_bodies(self):
        doc = json.loads((HERE / "relocations.json").read_text())
        shard = {w["id"]: w for w in json.loads(b.SHARD.read_text())["windows"]}
        self.assertEqual(len(doc["records"]), 17)
        for i, r in enumerate(doc["records"]):
            body = bytes.fromhex((HERE / "bodies" / ("%x.hex" % r["start"])).read_text())
            self.assertEqual(b.digest(body), r["source_body_sha256"])
            self.assertEqual(b.digest(body), r["rebuilt_sha256"])
            for f in r["relocations"]:
                self.assertEqual(body[f["offset"]:f["offset"] + 4], bytes(4))
            w = shard[r["id"]]
            self.assertEqual(w["source"]["body_sha256"], r["source_body_sha256"])
            self.assertEqual(w["relocations"]["pointer"], ["records", i, "relocations"])

    def test_wrong_body_rejected(self):
        doc = json.loads((HERE / "relocations.json").read_text())
        r = doc["records"][0]
        body = bytearray.fromhex((HERE / "bodies" / ("%x.hex" % r["start"])).read_text())
        body[0] ^= 1
        self.assertNotEqual(b.digest(bytes(body)), r["rebuilt_sha256"])


if __name__ == "__main__":
    unittest.main()
