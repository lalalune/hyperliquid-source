"""RE-002 #11364: unwind record reader, its controls, and the committed comparison."""
import importlib.util
from pathlib import Path
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-002-node115-unwind-comparison'
sys.path.insert(0, str(ROOT / 'tools'))
import unwind_compare_115 as unwind  # noqa: E402

SPEC = importlib.util.spec_from_file_location('unwind_comparison_packet', PACKET / 'compare.py')
compare = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(compare)

THROWING = 0x60bedc0  # rocksdb OptionTypeInfo::Parse: C++ personality, catches std::exception
PLAIN = 0x4e04fc0     # serialization body without an exception table


def relocatable(body, fde_tail, size, cie, lsda, personality, types):
    """A one-function object file built from the given record parts."""
    strings, symbols = bytearray(b'\0'), [(0, 0, 0, 0)]

    def symbol(name, kind, section, length=0):
        symbols.append((len(strings), kind, section, length))
        strings.extend(name.encode() + b'\0')
        return len(symbols) - 1
    text, table = symbol('', 3, 1), symbol('', 3, 2)
    symbol('probe', 0x12, 1, len(body))
    frame = cie + struct.pack('<IIiI', 12 + len(fde_tail), len(cie) + 4, 0, size) + fde_tail
    pc32, at = 2, len(cie)
    frame_rela = [(at + 8, text, 0)]
    if personality:
        frame_rela = [(19, symbol('DW.ref.' + personality, 0x10, 0), 0), (at + 8, text, 0), (at + 17, table, 0)]
    table_rela = [(field, symbol('DW.ref.' + name, 0x10, 0), 0) for field, name in types if name]

    def rela(rows):
        return b''.join(struct.pack('<QQq', where, sym << 32 | pc32, add) for where, sym, add in rows)
    symtab = b''.join(struct.pack('<IBBHQQ', name, info, 0, section, 0, length)
                      for name, info, section, length in symbols)
    names = b'\0.eh_frame\0'
    parts = [(0, 0, b'', 0, 0), (0, 1, body, 0, 0), (0, 1, lsda, 0, 0), (1, 1, frame, 0, 0),
             (0, 4, rela(frame_rela), 6, 3), (0, 4, rela(table_rela), 6, 2), (0, 2, symtab, 7, 3),
             (0, 3, bytes(strings), 0, 0), (0, 3, names, 0, 0)]
    blob, heads = bytearray(64), b''
    for name, kind, data, link, info in parts:
        heads += struct.pack('<IIQQQQIIQQ', name, kind, 0, 0, len(blob), len(data), link, info, 1, 24)
        blob += data
    blob[:64] = struct.pack('<16sHHIQQQIHHHHHH', b'\x7fELF\x02\x01\x01', 1, 62, 1, 0, 0, len(blob), 0,
                            64, 0, 0, 64, len(parts), len(parts) - 1)
    return bytes(blob) + heads


class UnwindComparison(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.target = unwind.load_target()

    def compiled(self, start, **change):
        """The target record of a function, rewritten as an object file and read back."""
        want = self.target.frame(start)
        blob = bytes(want['lsda'] or b'')
        types = []
        for index, name in enumerate(want['types'] or ()):
            types.append((self.type_field(blob, index), name))
        parts = dict(body=self.target.body(start, want['range']), fde_tail=want['cfa'], size=want['range'],
                     cie=want['cie'], lsda=blob, personality=want['personality'], types=types)
        parts.update(change)
        return unwind.Object(relocatable(**parts)).frame(1, 0)

    @staticmethod
    def type_field(blob, index):
        delta, pos = unwind.uleb(blob, 2, len(blob))
        return pos + delta - 4 * (index + 1)

    def test_every_record_decodes(self):
        frames = [self.target.frame(start) for start in self.target.fdes]
        tables = [f for f in frames if f['lsda']]
        self.assertEqual((len(frames), len(tables)), (135313, 52682))
        self.assertEqual(sum(len(f['sites']) for f in tables), 400843)
        self.assertEqual({f['personality'] for f in tables}, {'rust_eh_personality', '__gxx_personality_v0'})

    def test_object_reader_round_trip_and_controls(self):
        for start in (PLAIN, THROWING):
            want = self.target.frame(start)
            self.assertEqual(unwind.differences(self.compiled(start), want), [])
        want = self.target.frame(THROWING)
        self.assertIn('_ZTISt9exception', want['types'])
        renamed = self.compiled(THROWING, types=[(self.type_field(want['lsda'], i), n and '_ZTISt9bad_alloc')
                                                 for i, n in enumerate(want['types'])])
        self.assertEqual(unwind.cause(renamed, want), 'types')
        other = self.compiled(THROWING, personality='rust_eh_personality')
        self.assertEqual(unwind.cause(other, want), 'other-personality')
        self.assertEqual(unwind.cause(self.compiled(THROWING, size=want['range'] + 1), want), 'range')
        plain = self.target.frame(PLAIN)
        self.assertEqual(unwind.cause(plain, want | {'range': plain['range']}), 'compiled-has-no-table')

        program = bytearray(want['cfa'])
        program[5] ^= 1
        self.assertEqual(unwind.cause(self.compiled(THROWING, fde_tail=bytes(program)), want), 'cfa-program')
        padded = self.compiled(THROWING, fde_tail=want['cfa'] + bytes(4))
        self.assertEqual(unwind.cause(padded, want), 'padding')
        twice = self.compiled(THROWING, fde_tail=want['cfa'] + bytes(8))
        self.assertEqual(unwind.cause(twice, want), 'cfa-program')

        blob, length = want['lsda'], unwind.uleb(want['lsda'], 2, len(want['lsda']))[1]
        first = unwind.uleb(blob, length + 1, len(blob))[1]
        changed = bytearray(blob)
        changed[first] += 1  # start of the first call site
        self.assertEqual(unwind.cause(self.compiled(THROWING, lsda=bytes(changed)), want), 'call-site-ranges')

    def test_header_is_derived_from_the_records(self):
        result = compare.header(self.target)
        self.assertEqual((result['derived_bytes'], result['equal']), (1082516, True))
        start = min(self.target.fdes)
        row = self.target.fdes[start]
        self.target.fdes[start] = row | {'start': row['start'] + 1}
        try:
            changed = compare.header(self.target)
        finally:
            self.target.fdes[start] = row
        self.assertEqual((changed['equal'], changed['unequal_positions']), (False, 1))

    def test_committed_results(self):
        live, rows, _ = compare.check(self.target)
        self.assertEqual(sum(r['windows'] for r in live['results'].values()), rows)


if __name__ == '__main__':
    unittest.main()
