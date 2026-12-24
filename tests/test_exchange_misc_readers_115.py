"""Node #115 ExchangeMisc scalar field readers. Mutations stay in a copied image."""
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from artifacts import ROOT, check, manifest_item
from elf_index import sections
from fde_extents import fde_extents
import exchange_misc_readers_115 as packet

PACKET = ROOT / 'research/work-items/RE-008-exchange-misc-readers-115/evidence.json'


class ExchangeMiscReadersTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        check(packet.TARGET, manifest_item(ROOT, packet.RELATIVE))
        cls.data = packet.TARGET.read_bytes()
        _, cls.fdes, _ = fde_extents(cls.data)
        cls.result = packet.bind(cls.data, cls.fdes)

    def test_census(self):
        c = self.result['census']
        self.assertEqual({k: (len(v['A']['sites']), len(v['B']['sites'])) for k, v in c.items()},
                         {'aci': (9, 2), 'mtpt': (7, 3), 'pmc': (6, 2), 'tde': (7, 3), 'tce': (9, 5)})
        self.assertIn('0x5a07ec0', c['aci']['A']['functions'])
        self.assertIn('0x5a08720', c['aci']['B']['functions'])
        self.assertEqual(self.result['sha256'], packet.SHA256)
        self.assertFalse(self.result['gates_changed'])

    def test_epoch_date(self):
        self.assertEqual(packet.naive_date(packet.EPOCH_DATE), (1970, 1))

    def test_committed_packet_matches(self):
        self.assertEqual(packet.render(self.result), PACKET.read_bytes())
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(packet.main(['--out', tmp, '--check']), 0)

    def _patch(self, va, new):
        sec = next(s for s in sections(self.data) if s['type'] != 8 and s['address'] <= va < s['address'] + s['size'])
        off = sec['offset'] + va - sec['address']
        b = bytearray(self.data)
        b[off:off + len(new)] = new
        return bytes(b)

    def _rejects(self, data):
        with self.assertRaises(ValueError):
            packet.bind(data, self.fdes)

    def test_aci_offset_rejected(self):
        self._rejects(self._patch(0x5a07f85 + 3, b'\xd0'))      # +0x39c8 -> +0x39d0

    def test_div_rejected(self):
        self._rejects(self._patch(0x5a07f9d + 2, b'\xf3'))      # div rcx -> div rbx

    def test_range_low_rejected(self):
        self._rejects(self._patch(0x57c9f7e + 3, b'\x9e'))      # -0x2761 -> -0x2762

    def test_error_tag_rejected(self):
        self._rejects(self._patch(0x57c9f9c + 3, b'\xde'))      # 0xdd -> 0xde

    def test_tde_offset_rejected(self):
        self._rejects(self._patch(0x57ca27c + 2, b'\xfd'))      # +0x39fc -> +0x39fd

    def test_epoch_store_rejected(self):
        self._rejects(self._patch(0x54bfe47 + 7, b'\x1b'))      # 0xf6401a -> 0xf6401b

    def test_600_rejected(self):
        self._rejects(self._patch(packet.F600[0] + 6, b'\x83'))  # 600.0 -> other

    def test_dispatcher_store_rejected(self):
        self._rejects(self._patch(0x539e19c + 3, b'\x40'))      # +0x4538 -> +0x4540



class ExactTypeControls(unittest.TestCase):
    def test_naive_date_dword_width(self):
        # The pmc date field is a dword: spellings differing only
        # above bit 31 decode identically, and -1 is 0xffffffff.
        self.assertEqual(packet.naive_date(packet.EPOCH_DATE), (1970, 1))
        self.assertEqual(packet.naive_date(packet.EPOCH_DATE + (1 << 32)),
                         (1970, 1))
        self.assertEqual(packet.naive_date(packet.EPOCH_DATE - (1 << 32)),
                         (1970, 1))
        self.assertEqual(packet.naive_date(-1), (524287, 511))
        self.assertEqual(packet.naive_date(0xffffffff), (524287, 511))

    def test_exact_operands(self):
        class Va(int):
            pass
        class Keys(list):
            pass
        class Text(str):
            pass
        class Got(tuple):
            pass
        class Map(dict):
            pass
        class Blob(bytes):
            pass
        class Real(float):
            pass
        class Frozen(frozenset):
            pass
        self.assertEqual(packet.naive_date(0xf6401a), (1970, 1))
        _frame = packet.frame_of([{'start': 0x1000, 'end': 0x1010}])
        self.assertEqual(_frame(0x1005), 0x1000)
        self.assertIsNone(_frame(0x2000))
        self.assertEqual(packet.render({'a': 1}), b'{\n  "a": 1\n}\n')
        from pathlib import Path as _P
        class _SubPath(_P):
            pass
        for fn, args, kw in ((packet.fixed, (Blob(b'\x00'), 0, '00'), {}),
                         (packet.fixed, (b'\x00', Va(0), '00'), {}),
                         (packet.fixed, (b'\x00', 0, Text('00')), {}),
                         (packet.text, (Blob(b'x'),), {}),
                         (packet.text, (bytearray(b'x'),), {}),
                         (packet.census, (Blob(b'x'), 0), {}),
                         (packet.census, (b'x', True), {}),
                         (packet.frame_of, (Keys([]),), {}),
                         (packet.naive_date, (True,), {}),
                         (packet.naive_date, (Va(0xf6401a),), {}),
                         (packet.bind, (Blob(b'x'), []), {}),
                         (packet.bind, (b'x', Keys([])), {}),
                         (packet.render, (Map({'a': 1}),), {}),
                         (packet.generate, (_SubPath('x'),), {}),
                         (packet.generate, (), {'output': _SubPath('y')})):
            with self.assertRaisesRegex(ValueError, 'exact'):
                fn(*args, **kw)

    def test_census_no_wrap_before_text(self):
        # A disp32 at .text offset 0/1 has no opcode/ModRM pair before
        # it in the section; the census must not read them from the
        # section tail and report an operand before .text.
        import struct
        from unittest.mock import patch
        disp = 0x39c8
        raw = struct.pack('<i', disp)
        cases = ((raw + b'\x90\x90\x8b\x80', []),
                 (b'\x90' + raw + b'\x90\x8b', []),
                 (b'\x8b\x80' + raw, [0x1001]))
        for code, expected in cases:
            with patch.object(packet, 'text', return_value=(0x1000, code)):
                self.assertEqual(packet.census(b'x', disp), expected)

    def test_frame_entries_and_va_exact(self):
        class Frame(dict):
            pass
        frame = packet.frame_of([{'start': 0x1000, 'end': 0x1010}])
        self.assertEqual(frame(0x1005), 0x1000)
        self.assertIsNone(frame(0x2000))
        for fdes in ([Frame(start=0x1000, end=0x1010)],
                     [{'start': True, 'end': 2}],
                     [{'start': 0.0, 'end': 2.0}],
                     [{'start': 0x1000}],
                     [{'start': 0x1000, 'end': '0x1010'}]):
            with self.assertRaisesRegex(ValueError, 'exact dict FDE'):
                packet.frame_of(fdes)
        for va in (True, 4101.0, '0x1005'):
            with self.assertRaisesRegex(ValueError, 'exact int va'):
                frame(va)


class ExchangeMiscReadersSurrogateRender1815Test(unittest.TestCase):
    def test_render_refuses_surrogate_text_1815(self):
        # Exact str keys/values were accepted without a UTF-8
        # check, so a lone surrogate rendered as the invalid
        # JSON escape for U+D800 instead of refusing.
        self.assertEqual(packet.render({'a': 'x'}),
                         b'{\n  "a": "x"\n}\n')
        for bad in ({'a': '\ud800'}, {'\ud800': 1},
                    {'a': ['\udfff']}, {'a': ('\ud800',)}):
            with self.assertRaises(ValueError):
                packet.render(bad)


def _pinned_constants_refused_1045():
    # FIELDS/MISC_A/MISC_B rebound scanned substituted displacements and
    # layouts, FIXED rebound checked substituted instruction bytes or
    # none, EPOCH_DATE/F600 rebound moved the date and 600.0 witnesses,
    # GATE_HANDLERS rebound attested other gate sites, SHA256/RELATIVE
    # rebound moved the identity gate; any name deleted crashed raw. The
    # names could be rebound or deleted unchecked.
    import exchange_misc_readers_115 as mod
    names = ('RELATIVE', 'SHA256', 'MISC_A', 'MISC_B', 'FIELDS',
             'EPOCH_DATE', 'F600', 'FIXED', 'GATE_HANDLERS')
    saved = {name: getattr(mod, name) for name in names}
    def refused():
        try:
            mod.bind(b'', [])
        except ValueError as exc:
            assert 'not the pinned value' in str(exc), exc
        else:
            raise AssertionError('tampered constant accepted')
    try:
        for field in names:
            setattr(mod, field, object())
            try:
                refused()
            finally:
                setattr(mod, field, saved[field])
        mod.FIELDS = {}
        try:
            refused()
        finally:
            mod.FIELDS = saved['FIELDS']
        del mod.SHA256
        try:
            refused()
        finally:
            mod.SHA256 = saved['SHA256']
    finally:
        for name, value in saved.items():
            setattr(mod, name, value)
    assert mod.naive_date(mod.EPOCH_DATE) == (1970, 1)
    assert mod.FIELDS == {'aci': 192, 'mtpt': 200, 'pmc': 232,
                          'tde': 244, 'tce': 245}
    assert mod.MISC_A == 14600 and mod.MISC_B == 17528
    assert mod.F600 == (4560232, 600.0)
    assert mod.GATE_HANDLERS[0] == 92053344


class PinnedConstantsRefused1045(unittest.TestCase):
    def test_pinned_constants_refused_1045(self):
        _pinned_constants_refused_1045()

if __name__ == '__main__':
    unittest.main()
