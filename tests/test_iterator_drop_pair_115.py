"""Recompare both complete compiler sections and check the evidence set."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
ITEM = ROOT / "research/work-items/RE-002-i11390-iterator-drop-pair"


class IteratorDropPair(unittest.TestCase):
    def test_packet(self):
        files = ("README.md", "build_pair.py", "main.rs", "objects.bin", "offline.log",
                 "records.json", "verify.py")
        manifest = "".join(
            f"{hashlib.sha256((ITEM/name).read_bytes()).hexdigest()}  "
            f"{(ITEM/name).relative_to(ROOT).as_posix()}\n" for name in files
        )
        self.assertEqual((ITEM / "MANIFEST.sha256").read_bytes(), manifest.encode())

    def test_compiler_pair(self):
        records = json.loads((ITEM / "records.json").read_bytes())
        blob = (ITEM / "objects.bin").read_bytes()
        self.assertEqual(len(blob), 1317)
        for name, part, offsets in (("drop", blob[:379], [28, 59, 91]),
                                    ("iterator", blob[379:], [229, 298, 499, 904, 911, 917, 926, 932])):
            row = records[name]
            self.assertEqual(row["unwind"]["range"], len(part))
            self.assertEqual(hashlib.sha256(part).hexdigest(), row["sha256"])
            self.assertEqual([f["offset"] for f in row["fields"]], offsets)
            for k in offsets:
                self.assertEqual(part[k:k+4], bytes(4))
        calls = [f["symbol"] for f in records["drop"]["fields"] if f["kind"] == 4]
        self.assertEqual(calls, records["iterator"]["symbols"] * 2)

    def test_node115(self):
        actual = subprocess.check_output([sys.executable, "-B", ITEM / "verify.py"], cwd=ROOT, text=True)
        log = (ITEM / "offline.log").read_text()
        self.assertEqual(log, "Two rustc builds reproduced the objects and records\n" + actual)
        self.assertIn("367/379 raw, 367/367 fixed", actual)
        self.assertIn("906/938 raw, 906/906 fixed", actual)
        self.assertIn("Rejected 1317 byte changes, 11 addends", actual)


if __name__ == "__main__":
    unittest.main()
