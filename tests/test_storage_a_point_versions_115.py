"""Diagnostic coordinates are version evidence only, never a body match."""
import copy
import importlib.util
import json
from pathlib import Path
import unittest
from unittest.mock import patch

PACKET = Path(__file__).resolve().parents[1] / "research/work-items/RE-009-i3910-a-point-versions"
spec = importlib.util.spec_from_file_location("storage_point_versions", PACKET / "point_versions.py")
p = importlib.util.module_from_spec(spec)
spec.loader.exec_module(p)


class PointVersions(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.img = p.v.Image(p.ROOT / "artifacts/node/115/hl-node", target=True)
        cls.report = json.loads((PACKET / "records.json").read_bytes())

    def test_table_and_all_locations(self):
        target = p.describe(self.img, p.TABLE, True)
        self.assertEqual(self.report["sha256"], p.v.SHA)
        self.assertEqual(target, self.report["target"])
        self.assertEqual(self.report["offsets"], p.OFFSETS)
        self.assertFalse(self.report["credited"])
        for name, digest in self.report["inputs"].items():
            file = (PACKET if "/" not in name else p.ROOT) / name
            self.assertEqual(p.v.sha(file.read_bytes()), digest, name)
        for version, count in zip(p.VERSIONS, [2, 9], strict=True):
            result = self.report["builds"][version]
            self.assertEqual(result["locations_agree"], count)
            self.assertEqual(p.score(target, result["rows"]), count)
            self.assertNotEqual(target[0]["length"], result["rows"][0]["length"])
            self.assertNotEqual(target[3]["length"], result["rows"][3]["length"])

    def test_swapped_methods_and_range_trailer(self):
        slots = {p.TABLE: p.SITES[3], p.TABLE + 24: p.SITES[0]}
        with patch.dict(self.img.got, slots), self.assertRaises(ValueError):
            p.describe(self.img, p.TABLE, True)
        with self.assertRaises(ValueError):
            p.describe(self.img, 0x64494C0, True)

    def test_wrong_column_and_missing_edge(self):
        rows = copy.deepcopy(self.report["builds"]["1.53.1"]["rows"])
        rows[3]["locations"][0]["column"] ^= 1
        self.assertEqual(p.score(self.report["target"], rows), 8)
        rows[6]["locations"].clear()
        with self.assertRaises(ValueError):
            p.score(self.report["target"], rows)
