"""Request cooldown and book evidence checks."""
import copy
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / "research/work-items/RE-008-i3926-request-book"
spec = importlib.util.spec_from_file_location("request_book_115", HERE / "verify.py")
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)


class RequestBook(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.target = v.u.load_target()
        cls.raw = cls.target.body(v.START, 2734)
        cls.source = (HERE / "object.bin").read_bytes()
        cls.record = json.loads((HERE / "records.json").read_text())

    def test_full_extent_and_controls(self):
        v.verify(self.target, self.source, self.record)
        self.assertEqual(len(set(v.CONTROLS)), 16)

    def test_truncated_frame(self):
        with self.assertRaises(ValueError):
            v.check(self.target, self.raw[:-1])

    def test_changed_duration(self):
        wrong = bytearray(self.raw)
        wrong[0x2e2052b - v.START] ^= 8
        with self.assertRaisesRegex(ValueError, "one second"):
            v.check(self.target, bytes(wrong))

    def test_pending_guard(self):
        for pc in (0x2e205d9, 0x2e206b2):
            wrong = bytearray(self.raw)
            at = pc - v.START
            wrong[at + (wrong[at] == 0x0f)] ^= 1
            with self.assertRaisesRegex(ValueError, "instruction"):
                v.check(self.target, bytes(wrong))

    def test_altered_inner_evidence(self):
        changed = copy.deepcopy(self.record)
        changed["registration"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "entry"):
            v.verify(self.target, self.source, changed)

    def test_wrong_rust_body(self):
        with self.assertRaisesRegex(ValueError, "Rust symbol"):
            v.verify(self.target, self.source[:-1], self.record)

    def test_manifest(self):
        entries = (HERE / "MANIFEST.sha256").read_text().splitlines()
        expected = sorted(f'{v.digest(p.read_bytes())}  {p.name}' for p in HERE.iterdir()
                          if p.is_file() and p.name != 'MANIFEST.sha256')
        self.assertEqual(sorted(entries), expected)
