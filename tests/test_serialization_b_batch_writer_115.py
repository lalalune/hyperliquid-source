"""Static #115 paired dispatch and FDE checks."""
import hashlib
import json
from pathlib import Path
import runpy
import unittest
from unittest.mock import patch

PACKET = Path(__file__).resolve().parents[1] / "research/work-items/RE-005-ser-b-batch-writer"
V = runpy.run_path(str(PACKET / "verify.py"))


class BatchWriter(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.t = V["load"]()
        cls.data = json.loads((PACKET / "records.json").read_text())

    def test_recorded_branches(self):
        actual = V["generate"](self.t)
        expected = self.data.copy()
        registry = expected.pop("registry_snapshot")
        self.assertEqual(set(registry), set(actual["callees"]) | {hex(V["SIZE"])})
        self.assertEqual(expected, actual)
        rows = actual["functions"]
        for a in (V["SIZE"], V["WRITE"]):
            arms = rows[hex(a)]["arms"]
            self.assertEqual([r["tag"] for r in arms], list(range(9)))
            self.assertEqual(len({r["entry"] for r in arms}), 9)
            self.assertFalse(rows[hex(a)]["incoming_slots"])
        self.assertFalse(actual["credit"])
        self.assertIsNone(actual["total_function_windows"])

    def test_swapped_entries(self):
        original = V["read"]
        for table in V["TABLE"].values():
            def swap(t, section, addr, size):
                data = original(t, section, addr, size)
                if addr == table:
                    return data[4:8] + data[:4] + data[8:]
                return data

            with self.subTest(table=hex(table)), patch.dict(V["dispatch"].__globals__, read=swap):
                with self.assertRaisesRegex(ValueError, "wrong (size|vector) tag"):
                    V["generate"](self.t)

    def test_wrong_payload_callee(self):
        payload = V["PAYLOAD"]
        arms = payload[V["WRITE"]].copy()
        arms[0] = arms[2]  # Signature and vote in place of signature and header.
        with patch.dict(payload, {V["WRITE"]: arms}), self.assertRaisesRegex(ValueError, "payload"):
            V["generate"](self.t)

    def test_truncated_writer(self):
        with patch.dict(self.t.fdes[V["WRITE"]], range=2243), self.assertRaisesRegex(ValueError, "extent"):
            V["generate"](self.t)

    def test_manifest(self):
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (PACKET / "MANIFEST.sha256").read_text().splitlines() if line.strip()), ['README.md', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/src/bin/readers.rs', 'harness/src/main.rs', 'offline.log', 'rebuild.py', 'records.json', 'verify.py'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            checksum, path = line.split("  ")
            self.assertEqual(hashlib.sha256((PACKET / path).read_bytes()).hexdigest(), checksum)
