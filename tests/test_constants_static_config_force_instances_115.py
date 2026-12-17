"""Offline checks for RE-015-node115-static-config-force-instances (#3909)."""

from __future__ import annotations

import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-015-node115-static-config-force-instances"
NODE = ROOT / "artifacts/node/115/hl-node"


def _verify():
    spec = importlib.util.spec_from_file_location("re015_force_instances_verify", PACKET / "verify.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class ForceInstancesRecords(unittest.TestCase):
    def setUp(self):
        self.rec = json.loads((PACKET / "records.json").read_text())

    def test_committed_counts(self):
        r = self.rec
        self.assertEqual(r["instances_equal_masked"], 30)
        self.assertEqual((r["vtables"], r["vtables_outside_constants_cgu"]), (15, 14))
        self.assertEqual(r["bytes_outside_constants_cgu"], 14 * 2 * 102)
        self.assertEqual(r["instances_not_in_vtables"], [])
        self.assertTrue(r["only_location_differs"])
        self.assertEqual(len(r["distinct_locations"]), 1)
        self.assertEqual(r["distinct_locations"][0][1:3], [219, 49])
        self.assertEqual(r["once_call_sites"]["static_config_got_fdes"], 188)

    def test_other_lazy_is_separate(self):
        s = self.rec["once_call_sites"]
        self.assertEqual(s["per_vtable"]["0x6476b20"], {"other_static:0x64fd9a8": 138})
        self.assertEqual(s["fdes_with_vtable_lea_and_static_config_got"]["0x6476b20"], 2)
        sc = {k: v for k, v in s["fdes_with_vtable_lea"].items() if k != "0x6476b20"}
        self.assertEqual(sc, {k: s["fdes_with_vtable_lea_and_static_config_got"][k] for k in sc})
        self.assertEqual((s["proven_fdes_total"], s["proven_fdes_inside_got_consumers"]), (178, 178))
        for vt, counts in s["per_vtable"].items():
            if vt != "0x6476b20":
                self.assertGreaterEqual(counts.get("STATIC_CONFIG", 0), 1, vt)
        unresolved = sum(c.get("unresolved", 0) for c in s["per_vtable"].values())
        partial = sum(c.get("partial_GOT_SC", 0) for c in s["per_vtable"].values())
        self.assertEqual((unresolved, partial), (5, 8))
        words = self.rec["lazy_lock_words"]
        self.assertEqual(words["0x64f06c0"][1:], words["0x64fd958"][1:])
        self.assertNotEqual(words["0x64f06c0"][0], words["0x64fd958"][0])

    def test_noreturn_cfg_pass_proves_all_consumers(self):
        n = self.rec["once_call_sites_noreturn_cfg"]
        self.assertEqual((n["proven_fdes_total"], n["proven_fdes_inside_got_consumers"]), (188, 188))
        self.assertEqual(n["got_consumer_fdes_without_force_site"], 0)
        self.assertEqual(n["per_vtable"]["0x6476b20"], {"other_static:0x64fd9a8": 138})
        sc = {k: v for k, v in n["per_vtable"].items() if k != "0x6476b20"}
        self.assertEqual(len(sc), 14)
        self.assertTrue(all(set(v) == {"STATIC_CONFIG"} for v in sc.values()), sc)
        self.assertEqual(sum(v["STATIC_CONFIG"] for v in sc.values()), 207)
        self.assertEqual(len(n["noreturn_callees"]), 19)

    def test_reference_pair_is_cgu_member(self):
        rows = [r for r in self.rec["rows"] if r["in_constants_cgu"]]
        self.assertEqual([(r["vtable"], r["call_once"], r["call_mut"]) for r in rows], [("0x6411220", "0x1774c80", "0x1774bf0")])


@unittest.skipUnless(NODE.exists(), "node #115 binary required")
class ForceInstancesBinary(unittest.TestCase):
    def test_recompute_equals_records(self):
        v = _verify()
        data = NODE.read_bytes()
        out = v.summarise(v.Image(data))
        self.assertEqual(json.dumps(out, indent=1, sort_keys=True) + "\n", (PACKET / "records.json").read_text())

    def test_tampered_reference_rejected(self):
        v = _verify()
        img = v.Image(NODE.read_bytes())
        o = v.REF_CALL_MUT - img.text["address"] + img.text["offset"]
        data = bytearray(img.data)
        data[o + 1] ^= 0xFF
        bad = v.Image(bytes(data))
        with self.assertRaises(AssertionError):
            v.summarise(bad)


if __name__ == "__main__":
    unittest.main()
