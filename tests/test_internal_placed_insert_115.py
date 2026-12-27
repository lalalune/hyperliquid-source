# SPDX-License-Identifier: MIT
"""Internal and public order-insertion adapters on the pinned node #115."""
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-006-i3915-internal-placed-insert"
SHARD = ROOT / "research/byte-windows/orderbook-placed-insert-candidate.json"
sys.path[:0] = [str(ROOT / "tools"), str(PKT)]
import unwind_compare_115 as u
import unwind_registry as ur
import x86_115 as x

SPEC = importlib.util.spec_from_file_location("private_insert_115", PKT / "verify.py")
v = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(v)



def manifest_entries(text):
    """Parse MANIFEST.sha256 lines into {name: digest}, refusing a
    duplicate name, a malformed line, or a name escaping the packet."""
    entries = {}
    for line in text.splitlines():
        if not line.strip():
            continue
        digest, sep, name = line.partition("  ")
        if not sep or len(digest) != 64 or not name:
            raise ValueError(f"malformed MANIFEST line: {line!r}")
        if name.startswith("/") or ".." in name.split("/"):
            raise ValueError(f"MANIFEST name escapes the packet: {name!r}")
        if name in entries:
            raise ValueError(f"duplicate MANIFEST entry: {name!r}")
        entries[name] = digest
    return entries

class PlacedInsert(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.target = u.load_target()
        cls.image = x.Image(cls.target.data)
        cls.code = (PKT / "objects.bin").read_bytes()
        cls.records = json.loads((PKT / "records.json").read_text())
        cls.placed, cls.links = v.place(cls.image, cls.code, cls.records)

    def test_rebuild_and_controls(self):
        log = subprocess.check_output(
            [sys.executable, "-B", PKT / "verify.py", "--rebuild", "--controls"], cwd=ROOT, text=True
        )
        self.assertEqual(log, (PKT / "offline.log").read_text())

    def test_unplaced_and_linked_are_separate(self):
        v.check(self.target, self.code, self.records, self.placed, self.links)
        self.assertEqual(self.placed, (PKT / "placed.bin").read_bytes())
        self.assertEqual(v.piece(self.code, self.records["public"]), (v.TWIN / "bodies.bin").read_bytes())
        for path, raw in zip(v.PATHS, (955, 1089, 1087)):
            start, size = path[:2]
            row = self.records["private" if size == 1013 else "public"]
            body = v.piece(self.code, row)
            compared = v.bp.compare(body, self.target.body(start, size), row["fields"])
            self.assertEqual(compared["raw_equal_bytes"], raw)
            self.assertEqual(compared["equal_non_relocation_bytes"], size - 60)
            with self.assertRaisesRegex(ValueError, "withheld wrapper"):
                v.code_inputs(self.image, start)

    def test_engine_swap_changes_only_the_engine_operand(self):
        first, second = self.links[1:]
        row = self.records["public"]
        body = v.piece(self.code, row)
        wrong = v.resolve(body, row["fields"], v.PATHS[1][0], first | {"insert": second["insert"]})
        changes = {k for k, (x, y) in enumerate(zip(wrong, self.placed[1013:2157])) if x != y}
        self.assertTrue(changes and changes <= set(range(832, 836)))

    def test_one_wrong_drop_operand_fails(self):
        bad = copy.deepcopy(self.records)
        row = bad["private"]
        field = next(f for f in row["fields"] if v.role(f["symbol"]) == "release")
        field["addend"] = 0
        with self.assertRaisesRegex(ValueError, "relocation"):
            v.place(self.image, self.code, bad)

    def test_registry_and_original_objects(self):
        index = json.loads((ROOT / "research/byte-windows.json").read_bytes())
        local = PKT.relative_to(ROOT).as_posix()
        self.assertEqual(index["shards"].count(local + "/windows.json"), 1)
        new, = json.loads((PKT / "windows.json").read_text())["windows"]
        twins = json.loads(SHARD.read_text())["windows"]
        self.assertEqual(len(twins), 2)
        offset = 0
        for row, path in zip([new, *twins], v.PATHS):
            start, size = path[:2]
            self.assertEqual((row["start"], row["end"]), (start, start + size))
            self.assertNotIn("relocations", row)
            self.assertEqual(row["source"]["path"], local + "/placed.bin")
            self.assertEqual(row["source"]["offset"], offset)
            self.assertEqual(row["source"]["body_sha256"], v.sha(self.placed[offset:offset + size]))
            self.assertEqual(row["target_body_sha256"], v.sha(self.target.body(start, size)))
            self.assertTrue(ur.validate_unwind_record(row["unwind"], start, self.target))
            original = row["prior_candidate"]
            part = self.records["private" if size == 1013 else "public"]
            self.assertEqual(original["source"]["body_sha256"], part["sha256"])
            self.assertEqual((original["start"], original["end"]), (start, start + size))
            self.assertIn("relocations", original)
            offset += size
        for name in ("placed.bin", "objects.bin", "records.json"):
            self.assertEqual(index["evidence_sha256"][local + "/" + name], v.sha((PKT / name).read_bytes()))

    def test_packet(self):
        entries = manifest_entries((PKT / "MANIFEST.sha256").read_text())
        prefix = PKT.relative_to(ROOT).as_posix() + "/"
        files = {prefix + q.relative_to(PKT).as_posix() for q in PKT.rglob("*")
                 if q.is_file() and q.name != "MANIFEST.sha256"
                 and "__pycache__" not in q.parts}
        self.assertEqual(set(entries), files)
        for name, digest in entries.items():
            self.assertEqual(hashlib.sha256((ROOT / name).read_bytes()).hexdigest(), digest, name)


if __name__ == "__main__":
    unittest.main()
