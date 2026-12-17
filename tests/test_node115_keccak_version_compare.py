#!/usr/bin/env python3
import hashlib
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-node115-keccak-version-compare"
sys.path.insert(0, str(ROOT / "tools"))
from elf_index import sections

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


class KeccakVersionCompareTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = json.loads((PACKET / "comparison.json").read_text())
        cls.binaries = {
            version: (PACKET / f"sha3-asm-{version}-linked-text.bin").read_bytes()
            for version in ("0.1.8", "0.1.9")
        }
        cls.node = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        assert hashlib.sha256(cls.node).hexdigest() == TARGET
        text, = (s for s in sections(cls.node) if s["name"] == ".text")
        start = cls.report["section_va"]
        offset = text["offset"] + start - text["address"]
        cls.target = cls.node[offset:offset + cls.report["section_length"]]

    def test_target_and_complete_linked_sections(self):
        self.assertEqual(self.report["target_sha256"], TARGET)
        self.assertEqual(self.report["section_va"], 0x633A000)
        self.assertEqual(self.report["section_length"], 1613)
        self.assertEqual(len(self.target), 1613)
        for version, candidate in self.binaries.items():
            with self.subTest(version=version):
                self.assertEqual(candidate, self.target)
                self.assertEqual(self.report["builds"][version]["linked_raw_equal_bytes"], 1613)
                self.assertEqual(hashlib.sha256(candidate).hexdigest(),
                                 self.report["builds"][version]["linked_text_sha256"])

    def test_all_four_function_windows_match_both_builds(self):
        total = 0
        for version, candidate in self.binaries.items():
            rows = self.report["builds"][version]["functions"]
            self.assertEqual(len(rows), 4)
            for row in rows:
                with self.subTest(version=version, symbol=row["symbol"]):
                    lo = row["offset"]
                    hi = lo + row["end"] - row["start"]
                    self.assertEqual(candidate[lo:hi], self.target[lo:hi])
                    self.assertEqual(hashlib.sha256(candidate[lo:hi]).hexdigest(), row["sha256"])
                    self.assertEqual(row["raw_equal_bytes"], hi - lo)
            self.assertEqual(self.report["builds"][version]["function_raw_equal_bytes"], 1197)
            total += self.report["builds"][version]["function_raw_equal_bytes"]
        self.assertEqual(total, 2 * 1197)
        self.assertEqual(self.report["function_window_count"], 4)
        self.assertEqual(self.report["function_bytes_per_build"], 1197)

    def test_version_result_is_limited_to_indistinguishable_native_bytes(self):
        cross = self.report["cross_version"]
        self.assertTrue(cross["identical_generator_inputs"])
        self.assertTrue(cross["identical_generated_assembly"])
        self.assertTrue(cross["identical_linked_text"])
        self.assertEqual(self.binaries["0.1.8"], self.binaries["0.1.9"])
        dependencies = {row["version"]: row["sha3_asm_requirement"]
                        for row in self.report["keccak_asm_dependencies"]}
        self.assertEqual(dependencies, {"0.1.8": "0.1.8", "0.1.9": "0.1.9"})
        self.assertIn("cannot distinguish", self.report["inference"])
        self.assertEqual(self.report["registry_change"], "None; the four existing raw-equal windows are not duplicated.")

    def test_corruption_controls_are_non_vacuous_for_both_versions(self):
        for version in ("0.1.8", "0.1.9"):
            controls = {row["control"]: row["mismatch_offsets"]
                        for row in self.report["builds"][version]["negative_controls"]}
            self.assertEqual(controls, {"wrong-callee": [1190, 1191],
                                        "wrong-round-constant": [1344]})
            self.assertNotEqual(self.report["builds"][version]["before_link_raw_equal_bytes"], 1613)
            self.assertEqual(self.report["builds"][version]["before_link_raw_equal_bytes"], 1609)


if __name__ == "__main__":
    unittest.main()
