"""RE-015 (issue 3909): node 115 AwsName rmp_serde visit_enum 0x14be630 (and cross-check 0x14be160), relocation-qualified rebuild."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research" / "work-items" / "RE-015-node115-aws-name-visit-enum"
_SPEC = importlib.util.spec_from_file_location("re015_aws_name_visit_enum_verify", PACKET / "verify.py")
verify = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(verify)
WINDOW_ID = "node115-constants-aws-name-visit-enum-14be630"


class AwsNameVisitEnumTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.rec = json.loads((PACKET / "records.json").read_text(encoding="utf-8"))
        cls.ours = (PACKET / "ours.bin").read_bytes()
        cls.computed = verify.analyze()

    def test_manifest(self) -> None:
        lines = [x for x in (PACKET / "MANIFEST.sha256").read_text(encoding="utf-8").splitlines() if x.strip()]
        self.assertGreaterEqual(len(lines), 8)
        for line in lines:
            want, rel = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), want, rel)

    def test_records_reproduce_from_node(self) -> None:
        self.assertEqual(self.computed, self.rec)

    def test_functions(self) -> None:
        got = [(f["start"], f["end"], f["size"], f["relocation_fields"], f["raw_equal_bytes"], f["relocation_qualified"], f["masked_equal_twins"])
               for f in self.rec["functions"]]
        self.assertEqual(got, [("0x14be160", "0x14be627", 1223, 2, 1215, True, []), ("0x14be630", "0x14bf120", 2800, 81, 2602, True, [])])

    def test_callees_and_tables(self) -> None:
        ops = self.rec["functions"][1]["operands"]
        uv = [o for o in ops if o["role"] == "unit_variant"]
        self.assertEqual(len(uv), 1)
        self.assertEqual((uv[0]["calls"], uv[0]["node_size"], uv[0]["ours_size"], uv[0]["instructions_matched"], uv[0]["node_instructions"]), (79, 127, 127, 49, 49))
        for f in self.rec["functions"]:
            ai = [o for o in f["operands"] if o["role"] == "any_inner"]
            self.assertEqual(len(ai), 1)
            self.assertEqual(ai[0]["instructions_matched"], ai[0]["node_instructions"])
            self.assertEqual(ai[0]["window"], dict(component="foundation", id="node115-rmp-anyinner-14b3080"))
            self.assertEqual(sum(o["role"].startswith("jump table") and o["distinct_targets"] == 79 for o in f["operands"]), 1)

    def test_registry_entry(self) -> None:
        shard = json.loads((ROOT / "research/byte-windows/fp-constants.json").read_text(encoding="utf-8"))
        hits = [w for w in shard["windows"] if w["id"] == WINDOW_ID]
        self.assertEqual(len(hits), 1)
        w, f = hits[0], self.rec["functions"][1]
        self.assertEqual((w["start"], w["end"], w["component"]), (0x14BE630, 0x14BF120, "constants"))
        self.assertEqual(w["target_body_sha256"], f["node_sha256"])
        self.assertEqual(w["source"]["body_sha256"], hashlib.sha256(self.ours[f["ours_offset"]:f["ours_offset"] + 2800]).hexdigest())
        self.assertEqual(w["relocations"], dict(path="research/work-items/RE-015-node115-aws-name-visit-enum/records.json", pointer=["functions", 1, "relocations"]))
        self.assertFalse(any(x["start"] == 0x14BE160 for x in shard["windows"]))


if __name__ == "__main__":
    unittest.main()
