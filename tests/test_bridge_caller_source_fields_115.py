import json
import struct
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import bridge_caller_source_fields_115 as T  # noqa: E402


class BridgeCallerSourceFields115Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.result = T.collect(ROOT / "artifacts/node/115/hl-node")

    def test_two_complete_caller_extents(self):
        self.assertEqual([(row[0], row[1], row[2], row[3]) for row in self.result["functions"]], [
            (0x44D69F0, 0x44D7210, 2080, 368),
            (0x44D7210, 0x44D7860, 1616, 312),
        ])
        self.assertEqual(len(self.result["instructions"]), 680)

    def test_tag5_source_projection(self):
        rows = [(row[1], row[2], row[3]) for row in self.result["source_spans"] if row[0] == "tag5"]
        self.assertEqual(rows, [
            ("r8+0x58", "tag5_record+0x1", 16),
            ("r8+0x68", "tag5_record+0x11", 4),
            ("r8+0x6c", "tag5_record+0x15", 16),
            ("r8+0x7c", "tag5_record+0x25", 4),
            ("r8+0x0", "tag5_record+0x30", 8),
            ("r8+0x8", "tag5_record+0x38", 8),
        ])

    def test_tag4_source_spans_use_observed_stack_destinations(self):
        rows = [(row[1], row[2], row[3]) for row in self.result["source_spans"] if row[0] == "tag4"]
        self.assertEqual(rows, [
            ("r8+0x0", "rsp+0x1d0", 16),
            ("r8+0x10", "rsp+0x1e0", 16),
            ("r8+0x20", "rsp+0x230", 16),
            ("r8+0x30", "rsp+0x240", 16),
            ("r8+0x40", "rsp+0x210", 16),
            ("r8+0x50", "rsp+0x220", 16),
            ("r8+0x60", "rsp+0x250", 8),
        ])

    def test_tag4_preparer_and_followup_calls_are_distinct(self):
        self.assertEqual(self.result["tag4_preparer"], {
            "slot": "0x64e8cb8", "relocation_type": 8,
            "symbol_index": 0, "target": "0x364cc80", "call_site": "0x44d6ade",
        })
        self.assertEqual(self.result["tag4_followup_helper"], {
            "target": "0x46e1cb0", "call_site": "0x44d6d2e",
            "arguments": ["rsp+0x10", "rsp+0x170"],
        })

    def test_shared_relocated_outer_helper(self):
        self.assertEqual(self.result["outer_helper"], {
            "slot": "0x64eaae8", "relocation_type": 8,
            "symbol_index": 0, "target": "0x4526e40",
        })
        self.assertEqual(self.result["tagged_constructor"], {
            "slot": "0x64eab68", "relocation_type": 8,
            "symbol_index": 0, "target": "0x4526230",
        })

    def test_digest_guard_rejects_wrong_target(self):
        with patch.object(T, "TARGET_SHA256", "0" * 64):
            with self.assertRaisesRegex(ValueError, "digest mismatch"):
                T.collect(ROOT / "artifacts/node/115/hl-node")

    def test_packet_output_is_deterministic(self):
        with tempfile.TemporaryDirectory() as a, tempfile.TemporaryDirectory() as b:
            T.write_packet(self.result, Path(a))
            T.write_packet(self.result, Path(b))
            names = sorted(path.name for path in Path(a).iterdir())
            self.assertEqual(names, sorted(path.name for path in Path(b).iterdir()))
            self.assertEqual({name: (Path(a) / name).read_bytes() for name in names},
                             {name: (Path(b) / name).read_bytes() for name in names})
            manifest = (Path(a) / "MANIFEST.sha256").read_text()
            self.assertIn("evidence.json", manifest)
            self.assertEqual(json.loads((Path(a) / "evidence.json").read_text())["analysis"]["execution"],
                             "static decode only; captured executable was not run")


if __name__ == "__main__":
    unittest.main()


class ExactRecordTests(unittest.TestCase):
    """Inexact spellings of a section/relocation/packet record must fail closed."""

    ROWS = [{"name": ".rela.dyn", "offset": 0, "size": 48, "address": 0x1000},
            {"name": ".text", "offset": 0, "size": 10, "address": 0x2000}]

    def test_exact_records_still_read(self):
        T.require(True, "ok")
        self.assertEqual(T.section_by_name(self.ROWS, ".text")["address"], 0x2000)
        data = struct.pack("<QQq", 0x10, 8, 0x99) + struct.pack("<QQq", 0x20, (2 << 32) | 8, -5)
        self.assertEqual(T.relative_relocations(data, self.ROWS),
                         {0x10: (0, 8, 0x99), 0x20: (2, 8, -5)})

    def test_inexact_require_records_are_refused(self):
        with self.assertRaises(T.EvidenceError):
            T.require("x", "m")
        with self.assertRaises(T.EvidenceError):
            T.require(1, "m")
        with self.assertRaises(T.EvidenceError):
            T.require(False, 123)
        with self.assertRaisesRegex(ValueError, "pinned message"):
            T.require(False, "pinned message")

    def test_inexact_section_records_are_refused(self):
        with self.assertRaises(T.EvidenceError):
            T.section_by_name(tuple(self.ROWS), ".text")
        with self.assertRaises(T.EvidenceError):
            T.section_by_name([{"offset": 0}], ".text")
        with self.assertRaises(T.EvidenceError):
            T.section_by_name(self.ROWS, 123)
        with self.assertRaises(T.EvidenceError):
            T.section_by_name([{"name": 1}], True)
        with self.assertRaisesRegex(ValueError, "expected one .nope section"):
            T.section_by_name(self.ROWS, ".nope")
        with self.assertRaises(T.EvidenceError):
            T.section_by_name([{**self.ROWS[0], "bogus": 1}], ".rela.dyn")
        with self.assertRaises(T.EvidenceError):
            T.section_by_name([{**self.ROWS[0], "flags": True}], ".rela.dyn")

    def test_inexact_relocation_records_are_refused(self):
        one = [{"name": ".rela.dyn", "offset": 0, "size": 24}]
        data = struct.pack("<QQq", 0x10, 8, 1)
        with self.assertRaises(T.EvidenceError):
            T.relative_relocations(bytearray(data), one)
        with self.assertRaises(T.EvidenceError):
            T.relative_relocations(data, [{"name": ".rela.dyn", "offset": 0, "size": 24.0}])
        with self.assertRaises(T.EvidenceError):
            T.relative_relocations(b"", [{"name": ".rela.dyn", "offset": 0, "size": -24}])
        with self.assertRaises(T.EvidenceError):
            T.relative_relocations(b"\x00" * 10, one)
        dup = struct.pack("<QQq", 0x10, 8, 1) + struct.pack("<QQq", 0x10, 8, 2)
        with self.assertRaises(T.EvidenceError):
            T.relative_relocations(dup, self.ROWS)
        with self.assertRaisesRegex(ValueError, "malformed .rela.dyn size"):
            T.relative_relocations(b"\x00" * 30, [{"name": ".rela.dyn", "offset": 0, "size": 25}])

    def test_inexact_packet_records_are_refused(self):
        good = {"target": {"path": "x", "size": 3, "sha256": "a" * 64},
                "analysis": {"decoder": "Capstone", "version": "5.0.7", "coordinates": "c",
                             "execution": "static decode only; captured executable was not run"},
                "outer_helper": {"slot": "0x1", "relocation_type": 8, "symbol_index": 0, "target": "0x2"},
                "tag4_preparer": {"slot": "0x3", "relocation_type": 8, "symbol_index": 0,
                                  "target": "0x4", "call_site": "0x5"},
                "tag4_followup_helper": {"target": "0x6", "call_site": "0x7",
                                         "arguments": ["rsp+0x10", "rsp+0x170"]},
                "tagged_constructor": {"slot": "0x8", "relocation_type": 8, "symbol_index": 0, "target": "0x9"},
                "functions": [(0x1000, 0x1100, 256, 10, 0x40, "b" * 64)],
                "instructions": [(0x1000, 0x1000, 3, "4889d8", "mov", "rax, rbx")],
                "source_spans": [("tag4", "r8+0x0", "rsp+0x1d0", 16, 0x1000, "4889d8", 0x1003, "4889d8")]}
        with tempfile.TemporaryDirectory() as d:
            T.write_packet(good, Path(d))
            self.assertTrue((Path(d) / "MANIFEST.sha256").exists())
        import copy
        for mutate in (
                lambda r: r.pop("functions"),
                lambda r: r.update(bogus=1),
                lambda r: r.update(functions=[(True, 0x1100, 256, 10, 0x40, "b" * 64)]),
                lambda r: r.update(functions=[(0x1000, 0x1100, 256, 10, 0x40, "zz")]),
                lambda r: r.update(functions=[(0x1000, 0x1100, 255, 10, 0x40, "b" * 64)]),
                lambda r: r.update(instructions=[(0x1000, 0x1000, 3.0, "4889d8", "mov", "x")]),
                lambda r: r.update(source_spans=[("tag9", "r8+0x0", "rsp+0x1d0", 16, 0x1000, "4889d8", 0x1003, "4889d8")]),
                lambda r: r.update(source_spans=[("tag4", "r8+0x0", "rsp+0x1d0", -1, 0x1000, "4889d8", 0x1003, "4889d8")]),
        ):
            bad = copy.deepcopy(good)
            mutate(bad)
            with tempfile.TemporaryDirectory() as d:
                with self.assertRaises(T.EvidenceError):
                    T.write_packet(bad, Path(d))
        with self.assertRaises(T.EvidenceError):
            T.write_packet([], Path("unused"))
        with self.assertRaises(T.EvidenceError):
            T.collect("x")
        class SubPath(Path):
            pass
        with self.assertRaises(T.EvidenceError):
            T.collect(SubPath("x"))
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises(T.EvidenceError):
                T.write_packet(good, SubPath(d))

