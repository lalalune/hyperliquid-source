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

    def test_panic_locations(self):
        import importlib.util
        import struct
        from types import SimpleNamespace

        spec = importlib.util.spec_from_file_location("build_pair_115", ITEM / "build_pair.py")
        builder = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(builder)
        records = json.loads((ITEM / "records.json").read_bytes())
        locations = [f for f in records["iterator"]["fields"] if f["kind"] == 2]
        self.assertEqual([f["offset"] for f in locations], [911, 926])
        for field in locations:
            # One Location at section offset 8, with unrelated fields
            # immediately before and after it. The filename ends at EOF.
            name = field["path"].encode()
            payload = struct.pack("<QQII", 0, len(name), field["line"], field["column"])
            data = {1: bytes(8) + payload + bytes(8), 2: b"xx" + name}
            valid = {0: (1, 1, 0), 8: (1, 1, 1), 32: (1, 1, 0)}
            relocations = dict(valid)
            obj = SimpleNamespace(
                syms=[(0, 0, 1, 8, 24), (0, 0, 2, 1, len(name))],
                sh=[None] * 3,
                relocations=lambda section: relocations,
                section=data.__getitem__,
            )
            self.assertEqual(builder.location(obj, 0), {k: field[k] for k in ("path", "line", "column")})
            for label, change in (
                ("missing", {}),
                ("wrong kind", {8: (2, 1, 1)}),
                ("unknown symbol", {8: (1, 2, 1)}),
                ("short filename", {8: (1, 1, 2)}),
                ("negative start", {8: (1, 1, -2)}),
                ("overlap", {**valid, 4: (1, 1, 1)}),
                ("relocated line", {**valid, 24: (1, 1, 1)}),
            ):
                with self.subTest(offset=field["offset"], problem=label):
                    relocations = change
                    with self.assertRaisesRegex(ValueError, r"Location .*section 1\+0x8"):
                        builder.location(obj, 0)

    def test_node115(self):
        actual = subprocess.check_output([sys.executable, "-B", ITEM / "verify.py"], cwd=ROOT, text=True)
        log = (ITEM / "offline.log").read_text()
        self.assertEqual(log, "Two rustc builds reproduced the objects and records\n" + actual)
        self.assertIn("367/379 raw, 367/367 fixed", actual)
        self.assertIn("906/938 raw, 906/906 fixed", actual)
        self.assertIn("Rejected 1317 byte changes, 11 addends", actual)


if __name__ == "__main__":
    unittest.main()
