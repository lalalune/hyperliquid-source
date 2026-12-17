"""Info API 55-way selector and held-out serializer peer controls."""
from pathlib import Path
import runpy
import unittest

ROOT = Path(__file__).resolve().parents[1]
M = runpy.run_path(str(ROOT / "research/work-items/RE-015-alt-info-selector/replay.py"))


class InfoSelector(unittest.TestCase):
    def test_rebuild_and_link(self):
        report = M["replay"](False)
        self.assertEqual(report["stats"], {"bytes": 3642, "gain": 240, "fields": 60})
        selector, perp, spot = report["records"]
        self.assertEqual(len(selector["fields"][0]["arms"]), 24)
        self.assertEqual(sum(f["kind"] == "simd" for f in selector["fields"]), 40)
        self.assertEqual([len(r["fields"]) for r in (perp, spot)], [11, 8])
        # The same markPx wire key has different value encodings.
        methods = [next(f["destination"] for f in r["fields"] if f["field"] == "markPx")
                   for r in (perp, spot)]
        self.assertEqual(methods, [0x2ec4170, 0x2ebfd30])

    def test_peer_key_mismatch(self):
        v = M["V"]
        target = v["Target"]((ROOT / v["TARGET_REL"]).read_bytes())
        with self.assertRaisesRegex(ValueError, "wrong peer field"):
            M["witness"](target, 0x2ed8740, 200, 215, b"sZ")
