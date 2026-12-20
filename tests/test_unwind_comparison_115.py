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
COLD = 0x60bea8c      # its .cold part, with action records that no call site uses


def relocatable(body, fde_tail, size, cie, lsda, personality, types, code_rela=()):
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
             (0, 3, bytes(strings), 0, 0), (0, 3, names, 0, 0),
             (0, 4, b''.join(struct.pack('<QQq', at, text << 32 | kind, add) for at, kind, add in code_rela), 6, 1)]
    blob, heads = bytearray(64), b''
    for name, kind, data, link, info in parts:
        heads += struct.pack('<IIQQQQIIQQ', name, kind, 0, 0, len(blob), len(data), link, info, 1, 24)
        blob += data
    blob[:64] = struct.pack('<16sHHIQQQIHHHHHH', b'\x7fELF\x02\x01\x01', 1, 62, 1, 0, 0, len(blob), 0,
                            64, 0, 0, 64, len(parts), 8)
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

    def test_image_refuses_duplicate_eh_frame_section(self):
        # Image indexes sections by name; a second .eh_frame must not
        # silently shadow the first (and hide from eh_frame_records).
        data = bytearray(self.target.data)
        secs = unwind.sections(bytes(data))
        shoff = struct.unpack_from('<Q', data, 40)[0]
        entsize = struct.unpack_from('<H', data, 58)[0]
        names = next(s for s in secs if s['name'] == '.shstrtab')
        eh_name = data.index(b'.eh_frame\0', names['offset']) - names['offset']
        victim = next(i for i, s in enumerate(secs) if s['name'] == '.gcc_except_table')
        struct.pack_into('<I', data, shoff + victim * entsize, eh_name)
        with self.assertRaisesRegex(ValueError, 'duplicate section: .eh_frame'):
            unwind.Image(bytes(data))

    def test_image_refuses_symbol_names_outside_the_string_table(self):
        # A name offset past .dynstr (or unterminated inside it) must
        # not borrow the bytes of whatever section follows in the file.
        def mutated(mutate):
            data = bytearray(self.target.data)
            secs = {s['name']: s for s in unwind.sections(bytes(data))}
            mutate(data, secs)
            return bytes(data)

        def past_end(data, secs):
            struct.pack_into('<I', data, secs['.dynsym']['offset'] + 24, secs['.dynstr']['size'] + 4)
        with self.assertRaisesRegex(ValueError, 'name offset outside .dynstr'):
            unwind.Image(mutated(past_end))

        def unterminated(data, secs):
            dynstr = secs['.dynstr']
            struct.pack_into('<I', data, secs['.dynsym']['offset'] + 24, dynstr['size'] - 1)
            data[dynstr['offset'] + dynstr['size'] - 1] = ord('x')
        with self.assertRaisesRegex(ValueError, 'unterminated in .dynstr'):
            unwind.Image(mutated(unterminated))

    def test_every_record_decodes(self):
        frames = [self.target.frame(start) for start in self.target.fdes]
        tables = [f for f in frames if f['lsda']]
        self.assertEqual((len(frames), len(tables)), (135313, 52682))
        self.assertEqual(sum(len(f['sites']) for f in tables), 400843)
        self.assertEqual({f['personality'] for f in tables}, {'rust_eh_personality', '__gxx_personality_v0'})
        # The cold part of OptionTypeInfo::Parse: no call site there uses the catch record, but its type entry is a
        # link-time field all the same.
        self.assertEqual(self.target.frame(COLD)['types'], ('_ZTISt9exception',))

    def test_image_refuses_ambiguous_relocation_slots(self):
        # One slot, one name: a second credited relocation for a slot,
        # a symbol index past .dynsym, or a personality slot with no
        # relocation at all must not silently rename or crash.
        def mutated(mutate):
            data = bytearray(self.target.data)
            secs = {s['name']: s for s in unwind.sections(bytes(data))}
            mutate(data, secs)
            return bytes(data)

        def entries(data, secs):
            rela = secs['.rela.dyn']
            return rela, [struct.unpack_from('<QQq', data, rela['offset'] + 24 * i)
                          for i in range(rela['size'] // 24)]

        def duplicate_slot(data, secs):
            rela, rows = entries(data, secs)
            credited = [i for i, (_, info, _) in enumerate(rows) if info & 0xffffffff == 8]
            struct.pack_into('<Q', data, rela['offset'] + 24 * credited[1], rows[credited[0]][0])
        with self.assertRaisesRegex(ValueError, 'duplicate relocation slot'):
            unwind.Image(mutated(duplicate_slot))

        def symbol_outside(data, secs):
            rela, _ = entries(data, secs)
            struct.pack_into('<Q', data, rela['offset'] + 8, (0xffffffff << 32) | 1)
            struct.pack_into('<q', data, rela['offset'] + 16, 0)
        with self.assertRaisesRegex(ValueError, 'symbol index outside .dynsym'):
            unwind.Image(mutated(symbol_outside))

        slot = next(c['personality_slot'] for c in self.target.cies.values() if c['personality_slot'])
        start = next(f['start'] for f in self.target.fdes.values()
                     if self.target.cies[f['cie']]['personality_slot'] == slot)

        def move_personality_relocation(data, secs):
            rela, rows = entries(data, secs)
            moved = slot + 8
            while moved in self.target.slots:
                moved += 8
            for i, (at, _, _) in enumerate(rows):
                if at == slot:
                    struct.pack_into('<Q', data, rela['offset'] + 24 * i, moved)
                    return
            self.fail('personality slot has no relocation entry to move')
        image = unwind.Image(mutated(move_personality_relocation))
        with self.assertRaisesRegex(ValueError, 'personality slot has no relocation'):
            image.frame(start)

    def test_object_refuses_unbounded_tables(self):
        # The relocatable reader indexes its section, symbol and
        # string tables directly; an extent or index outside the
        # file must be refused by name, not read from whatever
        # bytes follow or crash with a bare IndexError/TypeError.
        cie = struct.pack('<II', 16, 0) + b'\x01zR\0\x01\x78\x10\x01\x1b\0\0\0'
        base = relocatable(b'\xc3', b'\0\0\0\0', 1, cie, b'', None, [])
        self.assertEqual(unwind.Object(base).frame(1, 0)['range'], 1)

        def mutated(mutate):
            data = bytearray(base)
            mutate(data)
            return bytes(data)

        def section(data, i):
            shoff = struct.unpack_from('<Q', data, 40)[0]
            return shoff + 64 * i, struct.unpack_from('<IIQQQQIIQQ', data, shoff + 64 * i)

        with self.assertRaisesRegex(ValueError, 'section name string table index'):
            unwind.Object(mutated(lambda d: struct.pack_into('<H', d, 62, 99)))
        with self.assertRaisesRegex(ValueError, 'section header table'):
            unwind.Object(mutated(lambda d: struct.pack_into('<Q', d, 40, len(d) + 64)))

        def symtab_size(data):
            at, s = section(data, 6)
            struct.pack_into('<Q', data, at + 32, s[5] + 3)
        with self.assertRaisesRegex(ValueError, 'multiple of 24'):
            unwind.Object(mutated(symtab_size))

        def name_past(data):
            _, s = section(data, 6)
            _, t = section(data, 7)
            struct.pack_into('<I', data, s[4] + 48, t[5] + 4)
        with self.assertRaisesRegex(ValueError, 'name offset outside .strtab'):
            unwind.Object(mutated(name_past))

        def xindex(data):
            _, s = section(data, 6)
            struct.pack_into('<H', data, s[4] + 48 + 6, 0xffff)
        with self.assertRaisesRegex(ValueError, 'SHT_SYMTAB_SHNDX'):
            unwind.Object(mutated(xindex))

    def test_object_refuses_ambiguous_records(self):
        # One relocation per field and one FDE per function place:
        # a second relocation or FDE must not silently decide which
        # symbol or record the comparison reads, and a record that
        # claims bytes past its section is not a record of the
        # object.
        cie = struct.pack('<II', 16, 0) + b'\x01zR\0\x01\x78\x10\x01\x1b\0\0\0'
        plain = relocatable(b'\xc3', b'\0\0\0\0', 1, cie, b'', None, [])
        pers_cie = struct.pack('<II', 25, 0) + b'\x01zPLR\0\x01\x78\x10\x07\x9b\0\0\0\0\x1b\x1b\0\0\0\0'
        pers = relocatable(b'\xc3', b'\x04\0\0\0\0\0\0\0', 1, pers_cie,
                           b'\xff\xff\x01\0', 'rust_eh_personality', [])
        self.assertEqual(unwind.Object(pers).frame(1, 0)['personality'], 'rust_eh_personality')

        def mutated(base, mutate):
            data = bytearray(base)
            mutate(data)
            return bytes(data)

        def section(data, i):
            shoff = struct.unpack_from('<Q', data, 40)[0]
            return shoff + 64 * i, struct.unpack_from('<IIQQQQIIQQ', data, shoff + 64 * i)

        def duplicate_relocation(data):
            _, s = section(data, 4)
            first = struct.unpack_from('<Q', data, s[4])[0]
            struct.pack_into('<Q', data, s[4] + 24, first)
        with self.assertRaisesRegex(ValueError, 'duplicate relocation'):
            unwind.Object(mutated(pers, duplicate_relocation)).frame_places()

        def no_relocation(data):
            at, _ = section(data, 4)
            struct.pack_into('<I', data, at + 44, 7)
        with self.assertRaisesRegex(ValueError, 'no relocation'):
            unwind.Object(mutated(plain, no_relocation)).frame_places()

        def back_off(data):
            _, s = section(data, 3)
            fde = s[4] + len(cie)
            struct.pack_into('<I', data, fde + 4, struct.unpack_from('<I', data, fde + 4)[0] + 4)
        with self.assertRaisesRegex(ValueError, 'does not name a CIE'):
            unwind.Object(mutated(plain, back_off)).frame_places()

        def record_beyond(data):
            _, s = section(data, 3)
            struct.pack_into('<I', data, s[4], struct.unpack_from('<I', data, s[4])[0] + 4096)
        with self.assertRaisesRegex(ValueError, 'outside .eh_frame'):
            unwind.Object(mutated(plain, record_beyond)).frame_places()

        def duplicate_fde(data):
            # Splice a second FDE for the same place (back-pointer
            # adjusted) and its relocation into the object.
            data = bytearray(data)
            shoff = struct.unpack_from('<Q', data, 40)[0]

            def sec(i):
                return struct.unpack_from('<IIQQQQIIQQ', data, shoff + 64 * i)
            frame = sec(3)
            fde = bytes(data[frame[4] + len(cie):frame[4] + frame[5]])
            fde2 = bytearray(fde)
            struct.pack_into('<I', fde2, 4, struct.unpack_from('<I', fde2, 4)[0] + len(fde))
            entry = struct.pack('<QQq', frame[5] + 8, (1 << 32) | 2, 0)
            for index, extra in ((3, bytes(fde2)), (4, entry)):
                s = sec(index)
                data = bytearray(data[:s[4] + s[5]] + extra + data[s[4] + s[5]:])
                shoff += len(extra)
                struct.pack_into('<Q', data, 40, shoff)
                for i in range(10):
                    row = struct.unpack_from('<IIQQQQIIQQ', data, shoff + 64 * i)
                    if row[4] > s[4]:
                        struct.pack_into('<Q', data, shoff + 64 * i + 24, row[4] + len(extra))
                struct.pack_into('<Q', data, shoff + 64 * index + 32, s[5] + len(extra))
            return bytes(data)
        with self.assertRaisesRegex(ValueError, 'duplicate FDE'):
            unwind.Object(duplicate_fde(plain)).frame_places()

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

    def test_linker_relaxations_are_checked(self):
        plain = self.target.frame(PLAIN)

        def check(body, kind, target):
            obj = unwind.Object(relocatable(body, plain['cfa'], len(body), plain['cie'], b'', None, [], [(3, kind, -4)]))
            code, fields = obj.body(1, 0, len(body))
            return unwind.same_code(code, fields, target) and obj.relaxed(1, 0, code, target)
        load = b'\x48\x8b\x05\0\0\0\0\xc3'  # mov rax, [rip + GOT slot]; ret
        self.assertTrue(check(load, 42, load[:3] + b'\x10\x20\x30\x40\xc3'))
        self.assertTrue(check(load, 42, b'\x48\x8d\x05\x10\x20\x30\x40\xc3'))   # relaxed to lea
        self.assertFalse(check(load, 42, b'\x48\x89\x05\x10\x20\x30\x40\xc3'))  # a store is no relaxation
        self.assertFalse(check(load, 42, b'\x49\x8d\x05\x10\x20\x30\x40\xc3'))  # other register
        self.assertFalse(check(load, 2, b'\x48\x8d\x05\x10\x20\x30\x40\xc3'))   # PC32 is never relaxed
        call = b'\x90\xff\x15\0\0\0\0\xc3'  # call [rip + GOT slot]
        self.assertTrue(check(call, 41, b'\x90\x67\xe8\x10\x20\x30\x40\xc3'))
        self.assertFalse(check(call, 41, b'\x90\x90\xe8\x10\x20\x30\x40\xc3'))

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
