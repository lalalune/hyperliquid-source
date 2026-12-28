"""RE-012 #3927: jump tables of compared node-runtime functions in node #115, as data windows."""
import hashlib
import importlib.util
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-012-i3927-jump-tables"
spec = importlib.util.spec_from_file_location("jump_tables_i3927", PACKET / "tables.py")
tables = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tables)
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402


class NodeRuntimeJumpTableWindows115(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = tables.templates.load()

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-012-i3927-jump-tables/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'offline.log', 'placed.bin', 'records.json', 'tables.py'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_against_target(self):
        self.assertEqual(tables.verify(self.image), (26, 2296))

    def test_exchanged_cases_and_a_wrong_operand_are_refused(self):
        name, start, field, cases = next(r for r in tables.recorded() if r[1] == 0x5A820D0)
        self.assertEqual(tables.place(self.image, [(name, start, field, cases)])[0][0]["cases"], cases)
        with self.assertRaises(ValueError):
            tables.place(self.image, [(name, start, field, [cases[1], cases[0]] + cases[2:])])
        with self.assertRaises(ValueError):
            tables.place(self.image, [(name, start, field + 1, cases)])

    def test_data_windows(self):
        components = json.loads((ROOT / "research/components.json").read_text())["components"]
        coverage = byte_progress.load_coverage(ROOT, "research/byte-windows.json", components)
        mine = [r for r in coverage["data_windows"] if r["id"].startswith("node115-node-runtime-jump-table-")]
        self.assertEqual((len(mine), sum(r["bytes"] for r in mine)), (26, 2296))
        self.assertTrue(all(r["raw_equal"] and r["component"] == "node-runtime" for r in mine))


if __name__ == "__main__":
    unittest.main()
