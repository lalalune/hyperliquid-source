import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from tools.action_dispatch_callsite_graph_115 import (
    DIGEST,
    EvidenceError,
    TARGET,
    build_rows,
    verify_direct_call,
    write_outputs,
)
from tools import action_dispatch_callsite_graph_115 as graph


class ActionDispatchCallsiteGraphTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.binary = TARGET.read_bytes()

    def test_target_bound_direct_call_crosswalk(self):
        rows, summary = build_rows(self.binary)
        self.assertEqual(hashlib.sha256(self.binary).hexdigest(), DIGEST)
        self.assertEqual(summary["direct_call_site_counts"], {
            "action_decoder": 2,
            "action_router": 5,
            "action_envelope": 2,
            "nested_action_parser": 2,
        })
        self.assertEqual(summary["decoder_router_shared_caller_fdes"], [])
        self.assertEqual(len(rows), 11)

    def test_regeneration_is_byte_stable(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            first = write_outputs(self.binary, root / "first")
            second = write_outputs(self.binary, root / "second")
            self.assertEqual(first, second)
            for name in ("call-sites.tsv", "summary.json"):
                self.assertEqual((root / "first" / name).read_bytes(), (root / "second" / name).read_bytes())
            self.assertEqual(json.loads((root / "first" / "summary.json").read_text()), first)

    def test_wrong_target_digest_rejected(self):
        altered = bytearray(self.binary)
        altered[-1] ^= 1
        with self.assertRaises(EvidenceError):
            build_rows(bytes(altered))

    def test_corrupted_call_displacement_rejected(self):
        from tools.elf_index import sections
        text = next(section for section in sections(self.binary) if section["name"] == ".text")
        site = 0x20F06D3
        offset = text["offset"] + site - text["address"]
        raw = bytearray(self.binary[offset:offset + 5])
        verify_direct_call(bytes(raw), site, 0x2B817D0)
        raw[1] ^= 1
        for damaged in (raw, bytes(raw)):
            with self.assertRaisesRegex(EvidenceError, "call target mismatch"):
                verify_direct_call(damaged, site, 0x2B817D0)

    def test_router_caller_fde_boundary_is_recorded(self):
        rows, _ = build_rows(self.binary)
        row = next(row for row in rows if row["call_site_va"] == "0x2c719c3")
        self.assertEqual(row["caller_fde_start"], "0x2c71250")
        self.assertEqual(row["caller_fde_end"], "0x2c71ea5")


class ExactTypeControls(unittest.TestCase):
    def test_direct_call_helpers_exact(self):
        import struct
        class Site(int):
            pass
        class Raw(bytes):
            pass
        raw = b"\xe8" + struct.pack("<i", 0x200 - 0x105)
        verify_direct_call(raw, 0x100, 0x200)
        with self.assertRaises(EvidenceError):
            build_rows(b"not the node binary")
        for fn, args in ((verify_direct_call, (Raw(raw), 0x100, 0x200)),
                         (verify_direct_call, (memoryview(raw), 0x100, 0x200)),
                         (verify_direct_call, (raw, True, 0x200)),
                         (verify_direct_call, (raw, Site(0x100), 0x200)),
                         (verify_direct_call, (raw, 0x100, 512.0)),
                         (build_rows, (bytearray(b"x"),)),
                         (build_rows, (bytearray(b"x"),)),
                         (write_outputs, (bytearray(b"x"),)),
                         (write_outputs, (b"x", "out"))):
            with self.subTest(fn=fn.__name__, args=repr(args)), \
                    self.assertRaisesRegex(ValueError, "requires exact"):
                fn(*args)

    def test_direct_call_qword_bounds(self):
        import struct
        def raw_for(site, target):
            return b"\xe8" + struct.pack("<i", target - site - 5)
        verify_direct_call(raw_for(0x100, 0x200), 0x100, 0x200)
        for site, target in ((-0x100, 0), (1 << 64, (1 << 64) + 0x100),
                             (0x100, -1), ((1 << 64) - 0x10, (1 << 64) + 0xF0)):
            with self.assertRaises(ValueError):
                verify_direct_call(raw_for(site, target), site, target)


class PinnedCensusTests(unittest.TestCase):
    def test_focal_and_expected_census_read_only(self):
        from tools.action_dispatch_callsite_graph_115 import EXPECTED, FOCAL
        with self.assertRaises(TypeError):
            FOCAL["action_decoder"] = 0
        with self.assertRaises(TypeError):
            EXPECTED[0x2B817D0] = ()
        self.assertEqual(FOCAL["action_decoder"], 0x2B817D0)



class DeletedModuleFieldTests(unittest.TestCase):
    def test_deleted_module_fields_refused(self):
        cases = [('DIGEST', lambda: graph.direct_calls(b'')), ('hashlib', lambda: graph.direct_calls(b'')), ('sections', lambda: graph.direct_calls(b'')), ('FOCAL', lambda: graph.direct_calls(b'')), ('struct', lambda: graph.verify_direct_call(b'\xe8\x00\x00\x00\x00', 0, 5)), ('EvidenceError', lambda: graph.verify_direct_call(b'\x00' * 5, 0, 0)), ('FIELDS', lambda: graph.write_outputs(b'', Path('/tmp'))), ('csv', lambda: graph.write_outputs(b'', Path('/tmp'))), ('json', lambda: graph.write_outputs(b'', Path('/tmp')))]
        for field, call in cases:
            saved = getattr(graph, field)
            delattr(graph, field)
            try:
                with self.assertRaisesRegex(ValueError, 'missing field'):
                    call()
            finally:
                setattr(graph, field, saved)


class PinnedConstants2315Test(unittest.TestCase):
    def test_tampered_pinned_constants_refused_2315(self):
        # DIGEST rebound spelled the digest check against
        # another binary; FOCAL={} scanned for no focal
        # address and returned {}; EXPECTED={} crashed
        # build_rows raw with KeyError; FIELDS=() wrote a
        # schema-less TSV header.
        binary = graph.TARGET.read_bytes()
        saved = {name: getattr(graph, name) for name in (
            'DIGEST', 'FOCAL', 'EXPECTED', 'FIELDS')}
        try:
            for field, bad, call in (
                    ('DIGEST', '0' * 64,
                     lambda: graph.direct_calls(binary)),
                    ('FOCAL', {}, lambda: graph.direct_calls(binary)),
                    ('EXPECTED', {}, lambda: graph.build_rows(binary)),
                    ('FIELDS', (), lambda: graph.write_outputs(
                        b'', Path('/tmp')))):
                setattr(graph, field, bad)
                try:
                    with self.assertRaisesRegex(
                            ValueError, 'not the pinned value'):
                        call()
                finally:
                    setattr(graph, field, saved[field])
        finally:
            for name, value in saved.items():
                setattr(graph, name, value)
        found = graph.direct_calls(binary)
        self.assertEqual([site for site, _ in found[0x2B817D0]],
                         [0x20F06D3, 0x20F0A29])
        rows, summary = graph.build_rows(binary)
        self.assertEqual(len(rows), 11)
        self.assertEqual(summary['direct_call_site_counts']
                         ['action_router'], 5)

if __name__ == "__main__":
    unittest.main()
