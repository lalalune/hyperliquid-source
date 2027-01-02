import json
import struct
import sys
import tempfile
import unittest
from pathlib import Path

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
        # TARGET_SHA256 itself is pinned, so give the guard another image of
        # the pinned size instead of another expected digest.
        class OtherImage:
            def read_bytes(self):
                return bytes(T.TARGET_SIZE)

        with self.assertRaisesRegex(ValueError, "digest mismatch"):
            T.collect(OtherImage())

    def test_relocation_operands_must_be_exact_and_in_bounds(self):
        data = struct.pack("<QQq", 0x1000, 8, 0x1234) + b"\x00" * 24

        def row(offset=0, size=24):
            return [{"name": ".rela.dyn", "offset": offset, "size": size}]

        class Name(str):
            pass

        class Row(dict):
            pass

        self.assertEqual(T.relative_relocations(data, row()),
                         {0x1000: (0, 8, 0x1234)})
        for bad_data, bad_rows in (
                (bytearray(data), row()),
                (memoryview(data), row()),
                (data, tuple(row())),
                (data, [Row(name=".rela.dyn", offset=0, size=24)]),
                (data, [{"name": Name(".rela.dyn"), "offset": 0, "size": 24}]),
                (data, row(offset=-24)),
                (data, row(size=-24)),
                (data, row(offset=True)),
                (data, row(size=24.0)),
                (data, row(offset=24, size=48)),
                (data, [{"offset": 0, "size": 24}]),
                (data, row() + [Row(name=".rela.dyn", offset=0, size=24)]),
                (data, row() + [{"offset": 0, "size": 24}]),
                (data, row() + [{"name": Name(".rela.dyn"),
                                 "offset": 0, "size": 24}])):
            with self.assertRaises(ValueError):
                T.relative_relocations(bad_data, bad_rows)

    def test_packet_output_is_deterministic(self):
        with tempfile.TemporaryDirectory() as a, tempfile.TemporaryDirectory() as b:
            T.write_packet(self.result, Path(a))
            T.write_packet(self.result, Path(b))
            names = sorted(path.name for path in sorted(Path(a).iterdir()))
            self.assertEqual(names, sorted(path.name for path in sorted(Path(b).iterdir())))
            self.assertEqual({name: (Path(a) / name).read_bytes() for name in names},
                             {name: (Path(b) / name).read_bytes() for name in names})
            manifest = (Path(a) / "MANIFEST.sha256").read_text()
            self.assertIn("evidence.json", manifest)
            self.assertEqual(json.loads((Path(a) / "evidence.json").read_text())["analysis"]["execution"],
                             "static decode only; captured executable was not run")



class TamperedPinnedConstantsTests(unittest.TestCase):
    def test_tampered_pinned_constants_refused_2115(self):
        # A rebound TARGET_SHA256 spelled another binary as
        # the node115 target; TAG4/TAG5_SPANS=() returned no
        # source-span evidence beside the caller claims; a
        # rebound OUTER_HELPER named another relocation
        # target as the outer bridge helper. The pin is
        # checked before the binary is read.
        saved = (T.TARGET_SHA256, T.TAG4_SPANS, T.TAG5_SPANS,
                 T.OUTER_HELPER)
        fields = ('TARGET_SHA256', 'TAG4_SPANS', 'TAG5_SPANS',
                  'OUTER_HELPER')
        try:
            for field, bad in (('TARGET_SHA256', '0' * 64),
                               ('TAG4_SPANS', ()),
                               ('TAG5_SPANS', ()),
                               ('OUTER_HELPER', 0)):
                setattr(T, field, bad)
                try:
                    with self.assertRaisesRegex(
                            ValueError, 'not the pinned value'):
                        T.collect(Path('/nonexistent'))
                finally:
                    setattr(T, field, saved[fields.index(field)])
        finally:
            (T.TARGET_SHA256, T.TAG4_SPANS, T.TAG5_SPANS,
             T.OUTER_HELPER) = saved
        # Intact constants keep the original outcome: the
        # missing binary is what refuses, not the pin.
        with self.assertRaises(OSError):
            T.collect(Path('/nonexistent'))


class DeletedModuleFieldTests(unittest.TestCase):
    def test_deleted_module_fields_refused(self):
        cases = [('require', lambda: T.section_by_name([], 'x')), ('struct', lambda: T.relative_relocations(b'', [])), ('hashlib', lambda: T.write_packet({}, Path('/tmp'))), ('json', lambda: T.write_packet({}, Path('/tmp'))), ('Cs', lambda: T.collect(Path('/nonexistent'))), ('sections', lambda: T.collect(Path('/nonexistent'))), ('TARGET_SIZE', lambda: T.collect(Path('/nonexistent'))), ('CAPSTONE_VERSION', lambda: T.collect(Path('/nonexistent')))]
        for field, call in cases:
            saved = getattr(T, field)
            delattr(T, field)
            try:
                with self.assertRaisesRegex(ValueError, 'missing field'):
                    call()
            finally:
                setattr(T, field, saved)

if __name__ == "__main__":
    unittest.main()
