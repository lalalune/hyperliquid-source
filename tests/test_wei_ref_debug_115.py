"""Replay and negative controls for RE-004-node115-wei-ref-debug."""
import hashlib
import importlib.util
import json
import unittest
from pathlib import Path

from replaced_rows import packet_rows

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-004-node115-wei-ref-debug"


class WeiRefDebug(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location("wei_ref_debug_115", PACKET / "run.py")
        cls.run_module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.run_module)
        cls.census = cls.run_module.census
        cls.doc = cls.census.verify()      # bytes, extents, digests and one flipped byte per window
        cls.plan = json.loads((PACKET / "plan.json").read_text())

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-004-node115-wei-ref-debug/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'census.json', 'harness/wei.rs', 'offline.log', 'plan.json', 'run.py'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, rel = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), digest, rel)

    def test_totals(self):
        self.assertEqual([(w["start"], w["end"] - w["start"], w["component"], w["dependency"]) for w in self.doc["windows"]],
                         [(0x43506C0, 145, "assets", None)])
        self.assertEqual(self.doc["raw_equal_bytes"], 122)

    def test_attribution(self):
        att, plan = self.run_module.attribution, self.plan
        self.assertEqual(att("wei_ref_debug", plan, [b"Wei", b")"]), ("assets", None))
        self.assertEqual(att("wei_ref_debug", plan, [b"Usd", b")"]), (None, None))
        self.assertEqual(att("<wei_debug::Wei as core::fmt::Debug>::fmt", plan, [b"Wei"]), (None, None))

    def test_registered_rows_equal_the_packet(self):
        rows = {w["start"]: w for w in self.census.byte_progress.load_registry(ROOT)["windows"]}
        for w in self.doc["windows"]:
            row, = packet_rows(ROOT, [rows[w["start"]]], PACKET.name)
            self.assertEqual((row["end"], row["source"]["body_sha256"], row.get("dependency"), row["component"]),
                             (w["end"], w["body_sha256"], w["dependency"], w["component"]))


if __name__ == "__main__":
    unittest.main()
