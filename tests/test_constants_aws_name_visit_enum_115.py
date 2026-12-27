"""RE-015 (issue 3909): node 115 AwsName rmp_serde visit_enum 0x14be630 (and cross-check 0x14be160), relocation-qualified rebuild."""

from __future__ import annotations

import copy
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
        cls.registry = verify.byte_progress.load_registry(ROOT)["windows"]
        cls.node = verify.Elf((ROOT / verify.TARGET_REL).read_bytes())

    def test_manifest(self) -> None:
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-015-node115-aws-name-visit-enum/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/src/bin/chain_ser.rs', 'harness/src/main.rs', 'offline.log', 'ours.bin', 'ours.json', 'records.json', 'variants.py', 'verify.py'])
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

    def test_live_callee_registration(self) -> None:
        # Preserve the original packet byte-for-byte; only this historical
        # annotation has advanced. All target-derived observations still match.
        expected = copy.deepcopy(self.rec)
        unit = [o for o in expected["functions"][1]["operands"] if o["role"] == "unit_variant"]
        self.assertEqual(unit[0]["window"], None)
        unit[0]["window"] = dict(id="node115-alt-decode7-14ceae0", component="foundation")
        self.assertEqual(verify.analyze(self.registry), expected)

    def check_unit_registration(self, window, source, relocations) -> None:
        self.assertEqual((window["id"], window["component"], window["target"],
                          window["start"], window["end"]),
                         ("node115-alt-decode7-14ceae0", "foundation", "node115", 0x14CEAE0, 0x14CEB5F))
        self.assertEqual(len(source), 127)
        self.assertEqual(verify.sha(source), window["source"]["body_sha256"])
        target = self.node.read(window["start"], 127)
        self.assertEqual(verify.sha(target), window["target_body_sha256"])
        self.assertEqual(relocations, [dict(offset=118, type=2, addend=-4)])
        external = [o for o in verify.operands(target, window["start"])
                    if not window["start"] <= o["target"] < window["end"]]
        self.assertEqual([o["field"] for o in external], [118])
        comparison = verify.byte_progress.compare(source, target, relocations)
        self.assertTrue(comparison["relocation_qualified"])
        self.assertEqual(comparison["raw_equal_bytes"], 123)
        self.assertEqual(verify.norm(source), verify.norm(target))

    def unit_registration(self):
        hits = [w for w in self.registry if w.get("target") == "node115" and w["start"] == 0x14CEAE0]
        self.assertEqual(len(hits), 1)
        window = hits[0]
        src = window["source"]
        self.assertEqual(src["length"], 127)
        source = (ROOT / src["path"]).read_bytes()[src["offset"]:src["offset"] + src["length"]]
        ref = window["relocations"]
        relocations = json.loads((ROOT / ref["path"]).read_text())
        for key in ref["pointer"]:
            relocations = relocations[key]
        return window, source, relocations

    def test_registered_unit_variant_bytes(self) -> None:
        self.check_unit_registration(*self.unit_registration())

    def test_registered_unit_variant_corruptions(self) -> None:
        window, source, relocations = self.unit_registration()
        for offset in (0, 118):
            with self.subTest(corrupt_byte=offset):
                corrupt = bytearray(source)
                corrupt[offset] ^= 1
                with self.assertRaises(AssertionError):
                    self.check_unit_registration(window, bytes(corrupt), relocations)
        corrupt = bytes([source[0] ^ 1]) + source[1:]
        rehashed = copy.deepcopy(window)
        rehashed["source"]["body_sha256"] = verify.sha(corrupt)
        with self.assertRaises(AssertionError):
            self.check_unit_registration(rehashed, corrupt, relocations)
        for changed in ([], [dict(offset=117, type=2, addend=-4)]):
            with self.subTest(relocations=changed), self.assertRaises(AssertionError):
                self.check_unit_registration(window, source, changed)
        wrong = copy.deepcopy(window)
        wrong["end"] += 1
        with self.assertRaises(AssertionError):
            self.check_unit_registration(wrong, source, relocations)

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
