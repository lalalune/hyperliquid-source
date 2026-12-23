import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import action_dispatch_shared_admission_115 as T  # noqa: E402


class SharedAdmissionEvidenceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = T.TARGET.read_bytes()
        cls.rows = T.load_rows()

    def test_all_router_handlers_are_pinned(self):
        result = T.verify_records(self.data, self.rows)
        self.assertEqual(result['handlers'], 92)
        self.assertEqual(result['common_first_calls'], 92)
        self.assertEqual(result['both_check_calls'], 92)
        self.assertGreaterEqual(result['pinned_calls'], 92 * 5)

    def test_literal_markers_keep_exceptions_visible(self):
        result = T.verify_records(self.data, self.rows)
        self.assertEqual(result['handlers_with_literal_0x120_store'], 88)
        self.assertEqual(result['handlers_with_literal_0x0f_tag_store'], 92)
        self.assertEqual(result['handlers_without_literal_0x120_store'], [
            '0x2c0ede0', '0x2c1fd40', '0x2c06530', '0x2c0a610',
        ])

    def test_existing_model_maps_to_ten_router_entries(self):
        result = T.verify_records(self.data, self.rows)
        self.assertEqual(result['exact_clone_model_indices'], [84, 1, 27, 21, 45, 55, 80, 6, 25, 8])

    def test_digest_damage_is_rejected(self):
        with self.assertRaises(T.EvidenceError):
            T.verify_records(self.data[:-1], self.rows)

    def test_missing_handler_is_rejected(self):
        with self.assertRaises(T.EvidenceError):
            T.verify_records(self.data, self.rows[:-1])

    def test_router_index_mutation_is_rejected(self):
        damaged = [dict(row) for row in self.rows]
        damaged[0]['tag'] = '0x87'
        with self.assertRaises(T.EvidenceError):
            T.verify_records(self.data, damaged)

    def test_call_displacement_mutation_is_rejected(self):
        damaged = bytearray(self.data)
        row = self.rows[0]
        site_s, kind, target_s = row['calls_to_second_gate'].split(',')[0].split(':')
        site, target = int(site_s, 16), int(target_s, 16)
        text = next(s for s in T.sections(self.data) if s['name'] == '.text')
        offset = site - text['address'] + text['offset'] + 1
        damaged[offset] ^= 1
        with self.assertRaisesRegex(T.EvidenceError, 'call target mismatch'):
            T.verify_call(bytes(damaged), text, site, kind, target)

    def test_result_marker_mutation_is_rejected(self):
        damaged = bytearray(self.data)
        row = next(row for row in self.rows if row['code120_sites'] != '-')
        site_s, expected_hex = row['code120_sites'].split(':')
        site, expected = int(site_s, 16), bytes.fromhex(expected_hex)
        text = next(s for s in T.sections(self.data) if s['name'] == '.text')
        offset = site - text['address'] + text['offset']
        damaged[offset + 4] ^= 1
        with self.assertRaisesRegex(T.EvidenceError, 'marker bytes differ'):
            T.verify_marker(bytes(damaged), text, site, expected, '0x120 store')



class ExactTypeControls(unittest.TestCase):
    def test_admission_helpers_exact(self):
        import struct
        class Site(int):
            pass
        class Text(dict):
            pass
        class Rows(list):
            pass
        text = {"address": 0x1000, "offset": 0, "size": 0x100}
        data = b"\xe8" + struct.pack("<i", 0x2000 - 0x1005) + b"\xc6\x00\x0f"
        self.assertEqual(T.parse_site_values("a:b,c:d", 2), [["a", "b"], ["c", "d"]])
        self.assertEqual(T.parse_site_values("-", 3), [])
        T.verify_call(data, text, 0x1000, "direct", 0x2000)
        T.verify_marker(data, text, 0x1005, b"\xc6\x00\x0f", "0x0f tag")
        for fn, args in ((T.parse_site_values, (b"a:b", 2)),
                         (T.parse_site_values, ("a:b", True)),
                         (T.parse_site_values, ("a:b", 2.0)),
                         (T.verify_call, (bytearray(data), text, 0x1000, "direct", 0x2000)),
                         (T.verify_call, (data, Text(text), 0x1000, "direct", 0x2000)),
                         (T.verify_call, (data, text, True, "direct", 0x2000)),
                         (T.verify_call, (data, text, Site(0x1000), "direct", 0x2000)),
                         (T.verify_call, (data, text, 0x1000, b"direct", 0x2000)),
                         (T.verify_call, (data, text, 0x1000, "direct", 8192.0)),
                         (T.verify_marker, (bytearray(data), text, 0x1005, b"\xc6\x00\x0f", "0x0f tag")),
                         (T.verify_marker, (data, text, 0x1005, bytearray(b"\xc6\x00\x0f"), "0x0f tag")),
                         (T.verify_marker, (data, text, 0x1005, b"\xc6\x00\x0f", b"0x0f tag")),
                         (T.verify_records, (bytearray(b"x"), [])),
                         (T.verify_records, (b"x", Rows())),
                         (T.verify_records, (b"x", ())),
                         (T.load_rows, ("handlers.tsv",))):
            with self.assertRaisesRegex(ValueError, "exact"):
                fn(*args)

    def test_section_record_fields_exact(self):
        import struct
        class Text(dict):
            pass
        data = b"\xe8" + struct.pack("<i", 0x2000 - 0x1005) + b"\xc6\x00\x0f"
        text = {"address": 0x1000, "offset": 0, "size": 0x100}
        T.verify_call(data, text, 0x1000, "direct", 0x2000)
        T.verify_marker(data, text, 0x1005, b"\xc6\x00\x0f", "0x0f tag")
        for bad in (Text(text),
                    {"address": 4096.0, "offset": 0, "size": 0x100},
                    {"address": 0x1000, "offset": False, "size": 0x100},
                    {"address": 0x1000, "offset": 0, "size": 256.0},
                    {"address": 0x1000, "offset": -len(data),
                     "size": 0x100},
                    {"address": -0x1000, "offset": 0, "size": 0x100},
                    {"address": 0x1000, "offset": 0, "size": -1},
                    {"address": 1 << 64, "offset": 0, "size": 0x100},
                    {"address": 0x1000, "offset": 1 << 64,
                     "size": 0x100},
                    {"address": 0x1000, "offset": 0, "size": 1 << 64},
                    {"address": 0x1000, "offset": 0}):
            with self.assertRaisesRegex(ValueError, "section record"):
                T.verify_call(data, bad, 0x1000, "direct", 0x2000)
            with self.assertRaisesRegex(ValueError, "section record"):
                T.verify_marker(data, bad, 0x1005, b"\xc6\x00\x0f",
                                "0x0f tag")


class PinnedConstants2315Test(unittest.TestCase):
    def test_tampered_pinned_constants_refused_2315(self):
        # DIGEST rebound spelled the digest check against
        # another binary; FIRST_CALLS=() / GATES=() spelled
        # the shared admission sequence empty, so the pinned
        # first-call/gate evidence verified nothing.
        data = T.TARGET.read_bytes()
        rows = T.load_rows()
        saved = {name: getattr(T, name) for name in (
            'DIGEST', 'FIRST_CALLS', 'GATES')}
        try:
            for field, bad in (('DIGEST', '0' * 64),
                               ('FIRST_CALLS', ()),
                               ('GATES', ())):
                setattr(T, field, bad)
                try:
                    with self.assertRaisesRegex(
                            ValueError, 'not the pinned value'):
                        T.verify_records(data, rows)
                finally:
                    setattr(T, field, saved[field])
        finally:
            for name, value in saved.items():
                setattr(T, name, value)
        result = T.verify_records(data, rows)
        self.assertEqual(result['handlers'], 92)
        self.assertEqual(result['common_first_calls'], 92)
        self.assertEqual(result['both_check_calls'], 92)

if __name__ == '__main__':
    unittest.main()
