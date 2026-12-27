"""Offline checks of the node startup serve-future drop (RE-001 3906)."""
import importlib.util
import json
import sys
import unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))  # tests/, for replaced_rows
from replaced_rows import DEPENDENCY_WAVES, unfilled  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-node115-foundation-serve-future-drop"
spec = importlib.util.spec_from_file_location("foundation_serve_future_drop", PACKET / "verify.py")
verify = importlib.util.module_from_spec(spec)
spec.loader.exec_module(verify)


class ServeFutureDrop(unittest.TestCase):
    def test_census(self):
        c = json.loads((PACKET / "census.json").read_text())
        self.assertEqual([w["start"] for w in c["windows"]], [0x2a98d90])
        self.assertEqual((c["total_bytes"], c["total_raw_equal_bytes"]), (33, 27))
        for w in c["windows"]:
            self.assertEqual([x["destination"] for x in w["callees"]], [0x2ab04c0, 0x2aa9cd0])

    def test_bodies_and_shard(self):
        c = json.loads((PACKET / "census.json").read_text())
        listed = json.loads(verify.SHARD.read_text())
        listed["windows"] = [unfilled(w, DEPENDENCY_WAVES) for w in listed["windows"]]
        self.assertEqual(listed, verify.shard(c))
        img = verify.Image()
        pool = (PACKET / "bodies.bin").read_bytes()
        for w in c["windows"]:
            body = pool[w["offset"]:w["offset"] + w["length"]]
            offs = [r["offset"] for r in w["relocations"]]
            tb = img.read(w["start"], w["length"])
            self.assertTrue(verify.masked_equal(body, offs, tb))
            bad = bytearray(body)
            bad[0] ^= 0xff
            self.assertFalse(verify.masked_equal(bytes(bad), offs, tb))


if __name__ == "__main__":
    unittest.main()
