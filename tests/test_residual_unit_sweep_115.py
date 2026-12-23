"""Offline replay of the harness bodies rebuilt at other codegen-unit counts (RE-001-node115-unit-sweep)."""
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-node115-unit-sweep"
spec = importlib.util.spec_from_file_location("residual_unit_sweep_115", PACKET / "check.py")
check = importlib.util.module_from_spec(spec)
spec.loader.exec_module(check)


class UnitSweep(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.node, cls.rows = check.harness.Node(), check.recipes()
        cls.records = json.loads((PACKET / "records.json").read_text())["records"]
        cls.blob = (PACKET / "bodies.bin").read_bytes()

    def test_records_cover_the_recipes(self):
        self.assertEqual([r["start"] for r in self.records], sum((row["starts"] for row in self.rows), []))
        self.assertTrue(all(r["consistent"] for r in self.records))
        for row in self.rows:
            self.assertTrue((ROOT / row["harness"] / "Cargo.lock").is_file(), row["harness"])

    def test_bodies_equal_the_node_and_controls_fail(self):
        for r in self.records:
            body = self.blob[r["source_offset"]:r["source_offset"] + r["source_length"]]
            self.assertEqual(check.harness.sha(body), r["source_body_sha256"])
            result = check.harness.byte_progress.compare(body, self.node.body(r["start"]), r["relocations"])
            self.assertTrue(result["relocation_qualified"], hex(r["start"]))
        check.controls(self.node, self.blob, self.records)

    def test_registered_windows_are_the_records(self):
        found = {}
        for shard in {row["shard"] for row in self.rows}:
            for w in json.loads((ROOT / shard).read_text())["windows"]:
                found[w["id"]] = w
        for _, w in check.windows(self.rows, self.records):
            self.assertEqual(found[w["id"]], w)


if __name__ == "__main__":
    unittest.main()
