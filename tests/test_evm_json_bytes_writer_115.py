import sys
import unittest
from pathlib import Path
import struct
import json

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
from elf_index import sections
import evm_json_bytes_writer_115 as subject


class EvmJsonBytesWriterTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.original = subject.TARGET.read_bytes()

    def test_records_reproduce(self):
        expected = (ROOT / 'research/work-items/evm-json-bytes-writer-115/records.json')
        self.assertEqual(subject.extract(self.original), json.loads(expected.read_text()))

    def test_wrong_target_identity_rejects(self):
        changed = bytearray(self.original)
        changed[-1] ^= 1
        with self.assertRaisesRegex(ValueError, 'target size/SHA-256 mismatch'):
            subject.extract(bytes(changed))

    def test_writer_quote_path_corruption_rejects(self):
        changed = bytearray(self.original)
        changed[0x25ce838 - 0x1000] ^= 1
        with self.assertRaisesRegex(ValueError, 'instruction witness mismatch at 0x25ce838'):
            subject.extract(bytes(changed), expected_digest=None)

    def test_hex_digit_table_corruption_rejects(self):
        changed = bytearray(self.original)
        rodata = next(s for s in sections(changed) if s['name'] == '.rodata')
        offset = rodata['offset'] + 0x455d40 - rodata['address']
        changed[offset + 10] ^= 1
        with self.assertRaisesRegex(ValueError, 'rodata witness mismatch at 0x455d40'):
            subject.extract(bytes(changed), expected_digest=None)

    def test_configuration_relocation_corruption_rejects(self):
        changed = bytearray(self.original)
        rela = next(s for s in sections(changed) if s['name'] == '.rela.dyn')
        for pos in range(rela['offset'], rela['offset'] + rela['size'], 24):
            slot = struct.unpack_from('<Q', changed, pos)[0]
            if slot == 0x64dfa60:
                changed[pos + 16] ^= 1
                break
        else:
            self.fail('configuration relocation not found')
        with self.assertRaisesRegex(ValueError, 'relocation target mismatch'):
            subject.extract(bytes(changed), expected_digest=None)



# ---- exact-record tests (appended) ----
import struct as _struct
import unittest as _unittest
from unittest import mock as _mock

_T = subject
_TEXT_ADDR, _TEXT_SIZE = 0x2500000, 0x600000
_RO_ADDR, _RO_OFF, _RO_SIZE = 0x450000, _TEXT_SIZE, 0x10000
_RELA_ADDR, _RELA_OFF = 0x460000, _TEXT_SIZE + _RO_SIZE


def _build_data():
    data = bytearray(_TEXT_SIZE + _RO_SIZE + 24 * len(_T.SLOT_TARGETS))
    for va, w in _T.TEXT_WITNESSES.items():
        raw = bytes.fromhex(w)
        data[va - _TEXT_ADDR:va - _TEXT_ADDR + len(raw)] = raw
    for va, exp in _T.RODATA_WITNESSES.items():
        data[_RO_OFF + va - _RO_ADDR:_RO_OFF + va - _RO_ADDR + len(exp)] = exp
    for i, (slot, target) in enumerate(sorted(_T.SLOT_TARGETS.items())):
        _struct.pack_into('<QQq', data, _RELA_OFF + 24 * i, slot, 8, target)
    return bytes(data)


def _good_secs():
    return [
        {"name": ".text", "type": 1, "address": _TEXT_ADDR, "size": _TEXT_SIZE, "offset": 0},
        {"name": ".rodata", "type": 1, "address": _RO_ADDR, "size": _RO_SIZE, "offset": _RO_OFF},
        {"name": ".rela.dyn", "type": 4, "address": _RELA_ADDR,
         "size": 24 * len(_T.SLOT_TARGETS), "offset": _RELA_OFF},
    ]


def _good_fdes():
    return (None, [{"start": s, "end": e} for s, e in _T.EXPECTED_FDES.items()])


class ExactRecordTests(_unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = _build_data()

    def extract(self, data=None, secs=None, fdes="GOOD", digest=None):
        data = self.data if data is None else data
        with _mock.patch.object(_T, "sections", lambda d: _good_secs() if secs is None else secs), \
             _mock.patch.object(_T, "eh_frame_records", lambda d, s: _good_fdes() if fdes == "GOOD" else fdes):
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
                        dict(sec, offset=True), dict(sec, offset=0.0), dict(sec, name=123),
                        {"name": ".text"}, [1, 2]):
            with self.assertRaises(_T.EvidenceError):
                _T.read_at(self.data, bad_sec, _TEXT_ADDR, 4)

    def test_relocation_spellings_refuse(self):
        self.assertEqual(len(_T.relocation_targets(self.data, _good_secs())), len(_T.SLOT_TARGETS))
        bad = bytearray(self.data)
        bad[_RELA_OFF + 16] ^= 1
        with self.assertRaisesRegex(ValueError, "relocation target mismatch"):
            _T.relocation_targets(bytes(bad), _good_secs())
        secs = _good_secs()
        secs[2] = dict(secs[2], size=25)
        with self.assertRaisesRegex(ValueError, "not a multiple of Elf64_Rela"):
            _T.relocation_targets(self.data, secs)
        secs = _good_secs()
        secs[2] = dict(secs[2], type=4.0)
        with self.assertRaises(_T.EvidenceError):
            _T.relocation_targets(self.data, secs)
        secs = _good_secs()
        secs[2] = dict(secs[2], size=96.0)
        with self.assertRaises(_T.EvidenceError):
            _T.relocation_targets(self.data, secs)
        secs = _good_secs()
        del secs[2]["offset"]
        with self.assertRaises(_T.EvidenceError):
            _T.relocation_targets(self.data, secs)
        for bad_secs in (tuple(_good_secs()), {"a": 1}):
            with self.assertRaises(_T.EvidenceError):
                _T.relocation_targets(self.data, bad_secs)
        for bad_data in (bytearray(self.data), list(self.data[:16])):
            with self.assertRaises(_T.EvidenceError):
                _T.relocation_targets(bad_data, _good_secs())

    def test_extract_data_and_digest_spellings_refuse(self):
        report = self.extract()
        self.assertEqual(report["target"]["release"], 115)
        self.assertEqual(report["literal_witnesses"]["0x455d40"], "0123456789abcdef")
        for bad_data in (bytearray(self.data), list(self.data[:16]), 5):
            with self.assertRaises(_T.EvidenceError):
                self.extract(data=bad_data)
        for bad_digest in (True, 1, "x", b"a" * 64, "A" * 64):
            with self.assertRaises(_T.EvidenceError):
                self.extract(digest=bad_digest)
        with self.assertRaisesRegex(ValueError, "target size/SHA-256 mismatch"):
            self.extract(digest="0" * 64)

    def test_extract_section_spellings_refuse(self):
        secs = _good_secs()
        secs[0] = dict(secs[0], type=True)
        with self.assertRaises(_T.EvidenceError):
            self.extract(secs=secs)
        secs = _good_secs()
        secs[0] = dict(secs[0], type=8.0)
        with self.assertRaises(_T.EvidenceError):
            self.extract(secs=secs)
        secs = _good_secs()
        secs[0] = dict(secs[0], type="x")
        with self.assertRaises(_T.EvidenceError):
            self.extract(secs=secs)
        secs = _good_secs()
        secs[0] = dict(secs[0], name=b".text")
        with self.assertRaises(_T.EvidenceError):
            self.extract(secs=secs)
        with self.assertRaises(_T.EvidenceError):
            self.extract(secs=_good_secs() + [dict(_good_secs()[0])])
        for bad_secs in (tuple(_good_secs()), {"a": 1}):
            with self.assertRaises(_T.EvidenceError):
                self.extract(secs=bad_secs)
        secs = _good_secs()
        del secs[0]["size"]
        with self.assertRaises(_T.EvidenceError):
            self.extract(secs=secs)

    def test_extract_fde_and_witness_spellings_refuse(self):
        rows = [{"start": float(a), "end": float(b)} for a, b in _T.EXPECTED_FDES.items()]
        with self.assertRaises(_T.EvidenceError):
            self.extract(fdes=(None, rows))
        rows = [{"start": a, "end": b} for a, b in _T.EXPECTED_FDES.items()]
        rows.append({"start": rows[0]["start"], "end": rows[0]["end"] + 16})
        with self.assertRaises(_T.EvidenceError):
            self.extract(fdes=(None, rows))
        rows = [{"start": a} for a in _T.EXPECTED_FDES]
        with self.assertRaises(_T.EvidenceError):
            self.extract(fdes=(None, rows))
        with self.assertRaises(_T.EvidenceError):
            self.extract(fdes=[1, 2, 3])
        with self.assertRaises(_T.EvidenceError):
            self.extract(fdes=(None, {"a": 1}))
        rows = [{"start": a, "end": a} for a in _T.EXPECTED_FDES]
        with self.assertRaises(_T.EvidenceError):
            self.extract(fdes=(None, rows))
        rows = [{"start": a, "end": b} for a, b in _T.EXPECTED_FDES.items()]
        rows[0] = dict(rows[0], end=rows[0]["end"] + 1)
        with self.assertRaisesRegex(ValueError, "FDE mismatch at"):
            self.extract(fdes=(None, rows))
        bad = bytearray(self.data)
        bad[0x25ce838 - _TEXT_ADDR] ^= 1
        with self.assertRaisesRegex(ValueError, "instruction witness mismatch at 0x25ce838"):
            self.extract(data=bytes(bad))
        bad = bytearray(self.data)
        bad[_RO_OFF + 0x455d40 - _RO_ADDR + 10] ^= 1
        with self.assertRaisesRegex(ValueError, "rodata witness mismatch at 0x455d40"):
            self.extract(data=bytes(bad))


if __name__ == '__main__':
    unittest.main()
