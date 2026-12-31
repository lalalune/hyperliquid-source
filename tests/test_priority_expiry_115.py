# SPDX-License-Identifier: MIT
"""The slab-based priority expiry helper, independently of the slice sibling."""
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-006-i3915-priority-expiry"
sys.path.insert(0, str(PACKET))
SPEC = importlib.util.spec_from_file_location("priority_expiry_115", PACKET / "verify.py")
v = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(v)


class PriorityExpiry(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.target = v.u.load_target()
        cls.image = v.x.Image(cls.target.data)
        cls.doc = json.loads((PACKET / "records.json").read_text())
        cls.raw = (PACKET / "objects.bin").read_bytes()
        cls.body = v.section(cls.raw, cls.doc["prune"])
        cls.shared = v.sibling(cls.image)
        cls.locations = v.anchors()
        cls.helpers = {k: (cls.doc[k]["symbol"], address) for k, address in cls.locations.items()}

    def test_fresh_build_and_source_controls(self):
        observed = subprocess.check_output([
            sys.executable, "-B", PACKET / "verify.py", "--rebuild", "--controls"
        ], cwd=ROOT, text=True)
        self.assertEqual(observed, (PACKET / "offline.log").read_text())

    def test_placement_and_all_helper_bodies(self):
        v.callers(self.image)
        row = self.doc["prune"]
        placed, bound = v.place(self.body, row["fields"], self.helpers, self.shared)
        self.assertEqual(placed, (PACKET / "placed.bin").read_bytes())
        self.assertEqual(len(bound), 20)
        self.assertEqual(len(self.raw), 5081)
        v.compare(self.target, self.raw, self.doc, placed, self.locations)
        original = v.bp.compare(self.body, placed, row["fields"])
        self.assertEqual((original["raw_equal_bytes"], original["equal_non_relocation_bytes"]), (2395, 2393))

    def test_wrong_definition_does_not_bind(self):
        doc = copy.deepcopy(self.doc)
        field = next(f for f in doc["prune"]["fields"] if v.ROLES["remove"] in f["symbol"])
        field["symbol"] += ".other"
        with self.assertRaisesRegex(ValueError, "helper identity"):
            v.place(self.body, doc["prune"]["fields"], self.helpers, self.shared)

    def test_wrong_clock_multiplier(self):
        rows = copy.deepcopy(self.doc["prune"]["fields"])
        constant = next(f for f in rows if f["kind"] == 2)
        constant["content"] = "000000000000f03f"  # 1.0 instead of 1,000.0
        with self.assertRaisesRegex(ValueError, "constant"):
            v.place(self.body, rows, self.helpers, self.shared)

    def test_window_retains_unplaced_observer(self):
        index = json.loads((ROOT / "research/byte-windows.json").read_bytes())
        here = PACKET.relative_to(ROOT).as_posix()
        self.assertEqual(index["shards"].count(here + "/windows.json"), 1)
        row, = json.loads((PACKET / "windows.json").read_text())["windows"]
        self.assertEqual((row["start"], row["end"]), (v.START, v.START + v.SIZE))
        self.assertEqual(row["source"]["path"], here + "/placed.bin")
        self.assertEqual(row["source"]["body_sha256"], v.sha((PACKET / "placed.bin").read_bytes()))
        self.assertEqual(row["target_body_sha256"], v.sha(self.target.body(v.START, v.SIZE)))
        self.assertNotIn("relocations", row)
        old = row["prior_candidate"]
        self.assertEqual(old["source"], dict(path=here + "/objects.bin", encoding="binary",
                                              offset=0, length=v.SIZE, body_sha256=v.sha(self.body)))
        self.assertEqual(old["relocations"], dict(path=here + "/records.json", pointer=["prune", "fields"]))
        self.assertTrue(v.ur.validate_unwind_record(row["unwind"], v.START, self.target))
        for name in ("objects.bin", "records.json", "placed.bin"):
            self.assertEqual(index["evidence_sha256"][here + "/" + name], v.sha((PACKET / name).read_bytes()))

    def test_manifest_matches_packet(self):
        files = sorted((f for f in PACKET.iterdir() if f.is_file() and f.name != "MANIFEST.sha256"),
                       key=lambda f: f.name)
        self.assertEqual((PACKET / "MANIFEST.sha256").read_text().splitlines(), [
            f"{hashlib.sha256(f.read_bytes()).hexdigest()}  {f.relative_to(ROOT).as_posix()}" for f in files
        ])


if __name__ == "__main__":
    unittest.main()
