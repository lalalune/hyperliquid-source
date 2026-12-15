import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import action_wire_d1_address_encoding_115 as subject
from elf_index import sections


class D1AddressEncodingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.original = subject.TARGET.read_bytes()

    def test_records_reproduce(self):
        expected = json.loads((ROOT / 'research/work-items/RE-005-node115-d1-address-encoding-bridge/records.json')
                              .read_text(encoding='utf-8'))
        self.assertEqual(subject.extract(self.original), expected)

    def test_wrong_target_identity_rejects(self):
        changed = bytearray(self.original)
        changed[-1] ^= 1
        with self.assertRaisesRegex(ValueError, 'target size/SHA-256 mismatch'):
            subject.extract(bytes(changed))

    def test_serializer_field_call_corruption_rejects(self):
        changed = bytearray(self.original)
        changed[0x240f20b - 0x1000] ^= 1
        with self.assertRaisesRegex(ValueError, 'instruction witness mismatch at 0x240f20b'):
            subject.extract(bytes(changed), expected_digest=None)

    def test_serializer_variant_pointer_adjustment_corruption_rejects(self):
        changed = bytearray(self.original)
        changed[0x2bced39 - 0x1000] ^= 1
        with self.assertRaisesRegex(ValueError, 'instruction witness mismatch at 0x2bced39'):
            subject.extract(bytes(changed), expected_digest=None)

    def test_serializer_variant_call_corruption_rejects(self):
        changed = bytearray(self.original)
        changed[0x2bced9e - 0x1000] ^= 1
        with self.assertRaisesRegex(ValueError, 'instruction witness mismatch at 0x2bced9e'):
            subject.extract(bytes(changed), expected_digest=None)

    def test_method_variant_pointer_adjustment_corruption_rejects(self):
        changed = bytearray(self.original)
        changed[0x36c3696 - 0x1000] ^= 1
        with self.assertRaisesRegex(ValueError, 'instruction witness mismatch at 0x36c3696'):
            subject.extract(bytes(changed), expected_digest=None)

    def test_enum_variant_literal_corruption_rejects(self):
        changed = bytearray(self.original)
        rodata = next(s for s in sections(changed) if s['name'] == '.rodata')
        offset = rodata['offset'] + 0x5f174d - rodata['address']
        changed[offset] ^= 1
        with self.assertRaisesRegex(ValueError, 'rodata witness mismatch at 0x5f174d'):
            subject.extract(bytes(changed), expected_digest=None)

    def test_method_callback_output_handoff_corruption_rejects(self):
        changed = bytearray(self.original)
        changed[0x442d194 - 0x1000] ^= 1
        with self.assertRaisesRegex(ValueError, 'instruction witness mismatch at 0x442d194'):
            subject.extract(bytes(changed), expected_digest=None)

    def test_typed_data_callback_reuse_corruption_rejects(self):
        changed = bytearray(self.original)
        changed[0x44289ca - 0x1000] ^= 1
        with self.assertRaisesRegex(ValueError, 'instruction witness mismatch at 0x44289b2'):
            subject.extract(bytes(changed), expected_digest=None)

    def test_typed_data_hash_handoff_corruption_rejects(self):
        changed = bytearray(self.original)
        changed[0x44340ef - 0x1000] ^= 1
        with self.assertRaisesRegex(ValueError, 'instruction witness mismatch at 0x44340ef'):
            subject.extract(bytes(changed), expected_digest=None)



# ---- exact-record tests (appended) ----
import unittest as _unittest
from unittest import mock as _mock
from pathlib import Path as _Path

_T = subject
_TEXT_ADDR, _TEXT_SIZE = 0x2400000, 0x2300000
_RO_ADDR, _RO_OFF, _RO_SIZE = 0x5E0000, _TEXT_SIZE, 0x20000


def _build_data():
    data = bytearray(_TEXT_SIZE + _RO_SIZE)
    for va, w in _T.TEXT_WITNESSES.items():
        raw = bytes.fromhex(w)
        data[va - _TEXT_ADDR:va - _TEXT_ADDR + len(raw)] = raw
    for va, exp in _T.RODATA_WITNESSES.items():
        data[_RO_OFF + va - _RO_ADDR:_RO_OFF + va - _RO_ADDR + len(exp)] = exp
    return bytes(data)


def _good_secs():
    return [
        {"name": ".text", "type": 1, "address": _TEXT_ADDR, "size": _TEXT_SIZE, "offset": 0},
        {"name": ".rodata", "type": 1, "address": _RO_ADDR, "size": _RO_SIZE, "offset": _RO_OFF},
    ]


def _good_fdes():
    return (None, [{"start": s, "end": e} for s, e in _T.EXPECTED_FDES.items()])


def _read_text(schema=None, arms=None):
    def fake(self, encoding=None, errors=None):
        p = str(self)
        if p.endswith("eip712.tsv"):
            return schema if schema is not None else "start\tencode_type\ttype_hash\n0x44290c0\t" + _T.EIP712_TYPE + "\tabc\n"
        return arms if arms is not None else "0x2bce570\t75\t0x2bced39\tAction\tSendToEvmWithData\ttype\tsendToEvmWithData\tself+8\t-\t0x240eef0\t28\n"
    return fake


class ExactRecordTests(_unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = _build_data()

    def extract(self, data=None, secs=None, fdes="GOOD", digest=None, schema=None, arms=None):
        data = self.data if data is None else data
        with _mock.patch.object(_T, "sections", lambda d: _good_secs() if secs is None else secs), \
             _mock.patch.object(_T, "eh_frame_records", lambda d, s: _good_fdes() if fdes == "GOOD" else fdes), \
             _mock.patch.object(_Path, "read_text", _read_text(schema, arms)):
            return _T.extract(data, expected_digest=digest)

    def test_require_and_read_at_spellings_refuse(self):
        self.assertIsNone(_T.require(True, "ok"))
        with self.assertRaisesRegex(ValueError, "pinned message"):
            _T.require(False, "pinned message")
        for bad in ("x", 1, [], None, 0.0):
            with self.assertRaises(_T.EvidenceError):
                _T.require(bad, "m")
        with self.assertRaises(_T.EvidenceError):
            _T.require(False, 123)
        sec = _good_secs()[0]
        self.assertEqual(_T.read_at(self.data, sec, _TEXT_ADDR, 4), self.data[:4])
        with self.assertRaisesRegex(ValueError, "span is outside .text"):
            _T.read_at(self.data, sec, 0, 4)
        with self.assertRaisesRegex(ValueError, "span is outside file"):
            _T.read_at(self.data[:8], sec, _TEXT_ADDR, 16)
        for va, size in ((True, 1), (float(_TEXT_ADDR), 4), (_TEXT_ADDR, True),
                         (_TEXT_ADDR, 2.0), (_TEXT_ADDR, -1), (-1, 4)):
            with self.assertRaises(_T.EvidenceError):
                _T.read_at(self.data, sec, va, size)
        for bad_data in (bytearray(self.data), list(self.data[:16]), 5, "abcd"):
            with self.assertRaises(_T.EvidenceError):
                _T.read_at(bad_data, sec, _TEXT_ADDR, 4)
        for bad_sec in (dict(sec, address=True), dict(sec, size=float(_TEXT_SIZE)),
                        dict(sec, offset=True), dict(sec, offset=0.0),
                        dict(sec, name=123), dict(sec, type="x"),
                        {"name": ".text"}, [1, 2]):
            with self.assertRaises(_T.EvidenceError):
                _T.read_at(self.data, bad_sec, _TEXT_ADDR, 4)

    def test_extract_data_and_digest_spellings_refuse(self):
        report = self.extract()
        self.assertEqual(report["target"]["release"], 115)
        self.assertEqual(report["typed_data_schema"], _T.EIP712_TYPE)
        for bad_data in (bytearray(self.data), list(self.data[:10]), 5, "x"):
            with self.assertRaises(_T.EvidenceError):
                self.extract(data=bad_data)
        for bad_digest in (True, 1, "x", b"a" * 64, "A" * 64, "a" * 63):
            with self.assertRaises(_T.EvidenceError):
                self.extract(digest=bad_digest)
        with self.assertRaisesRegex(ValueError, "target size/SHA-256 mismatch"):
            self.extract(digest="0" * 64)

    def test_section_record_spellings_refuse(self):
        self.assertEqual(self.extract()["target"]["size"], len(self.data))
        def with_text(**kw):
            secs = _good_secs()
            secs[0] = dict(secs[0], **kw)
            return secs
        for bad_secs in (with_text(type=True), with_text(type=8.0), with_text(type="x"), with_text(extra=1),
                         with_text(name=b".text"), with_text(type=8),
                         with_text(address=True), with_text(size=float(_TEXT_SIZE)),
                         _good_secs() + [dict(_good_secs()[0])],
                         tuple(_good_secs()), {"a": 1}, []):
            with self.assertRaises(_T.EvidenceError):
                self.extract(secs=bad_secs)
        secs = _good_secs()
        del secs[0]["size"]
        with self.assertRaises(_T.EvidenceError):
            self.extract(secs=secs)
        secs = _good_secs()
        secs[1] = dict(secs[1], type=8)
        with self.assertRaises(_T.EvidenceError):
            self.extract(secs=secs)

    def test_eh_frame_parser_reads_the_snapshotted_sections(self):
        seen = {}
        def capture(d, s):
            seen["secs"] = s
            return _good_fdes()
        with _mock.patch.object(_T, "sections", lambda d: _good_secs()), \
             _mock.patch.object(_T, "eh_frame_records", capture), \
             _mock.patch.object(_Path, "read_text", _read_text(None, None)):
            _T.extract(self.data, expected_digest=None)
        self.assertEqual(seen["secs"], _T._sections_snapshot(_good_secs()))

    def test_fde_record_spellings_refuse(self):
        self.assertEqual(len(self.extract()["fdes"]), len(_T.EXPECTED_FDES))
        rows = [{"start": float(a), "end": float(b)} for a, b in _T.EXPECTED_FDES.items()]
        with self.assertRaises(_T.EvidenceError):
            self.extract(fdes=(None, rows))
        rows = [{"start": a, "end": b} for a, b in _T.EXPECTED_FDES.items()]
        rows[0] = dict(rows[0], end=True)
        with self.assertRaises(_T.EvidenceError):
            self.extract(fdes=(None, rows))
        rows = [{"start": a, "end": b} for a, b in _T.EXPECTED_FDES.items()]
        rows.append(dict(rows[0]))
        with self.assertRaises(_T.EvidenceError):
            self.extract(fdes=(None, rows))
        rows = [{"start": a} for a in _T.EXPECTED_FDES]
        with self.assertRaises(_T.EvidenceError):
            self.extract(fdes=(None, rows))
        for bad_pair in ([1, 2, 3], (None, {"a": 1}), None, (None, [{"start": 5, "end": 5}])):
            with self.assertRaises(_T.EvidenceError):
                self.extract(fdes=bad_pair)
        rows = [{"start": a, "end": b} for a, b in _T.EXPECTED_FDES.items()]
        rows[0] = dict(rows[0], extra=1)
        with self.assertRaises(_T.EvidenceError):
            self.extract(fdes=(None, rows))
        rows = [{"start": a, "end": b} for a, b in _T.EXPECTED_FDES.items()]
        rows[0] = dict(rows[0], end=rows[0]["end"] + 1)
        with self.assertRaisesRegex(ValueError, "FDE mismatch at"):
            self.extract(fdes=(None, rows))

    def test_witness_and_evidence_row_spellings_refuse(self):
        self.assertEqual(self.extract()["serializer_binding"]["variant_index"], 75)
        bad = bytearray(self.data)
        bad[0x240f20b - _TEXT_ADDR] ^= 1
        with self.assertRaisesRegex(ValueError, "instruction witness mismatch at 0x240f20b"):
            self.extract(data=bytes(bad))
        bad = bytearray(self.data)
        bad[_RO_OFF + 0x5f174d - _RO_ADDR] ^= 1
        with self.assertRaisesRegex(ValueError, "rodata witness mismatch at 0x5f174d"):
            self.extract(data=bytes(bad))
        with self.assertRaisesRegex(ValueError, "lacks the exact d1 builder schema"):
            self.extract(schema="start\tencode_type\n0x1\tOther\n")
        dup = "0x44290c0\t" + _T.EIP712_TYPE + "\tx\n0x44290c0\t" + _T.EIP712_TYPE + "\ty\n"
        with self.assertRaises(_T.EvidenceError):
            self.extract(schema=dup)
        with self.assertRaisesRegex(ValueError, "lacks the d1 payload serializer binding"):
            self.extract(arms="0x2bce570\t75\t0x2bced39\tAction\tNoop\ttype\tnoop\tself+8\t-\t0x240eef0\t28\n")
        dup_arm = ("0x2bce570\t75\t0x2bced39\tAction\tSendToEvmWithData\ttype\tsendToEvmWithData\tself+8\t-\t0x240eef0\t28\n" * 2)
        with self.assertRaises(_T.EvidenceError):
            self.extract(arms=dup_arm)
        with self.assertRaises(_T.EvidenceError):
            self.extract(schema=b"0x44290c0\t" + _T.EIP712_TYPE.encode() + b"\n")


if __name__ == '__main__':
    unittest.main()
