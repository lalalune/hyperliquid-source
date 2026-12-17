"""Fail-closed controls for dispatcher_table_static section readers."""
import struct, sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import dispatcher_table_static as subject

def sec(name='.rela.dyn', typ=4, flags=2, addr=0x402000, off=0x2000, size=24):
    return {'name': name, 'type': typ, 'flags': flags,
            'address': addr, 'offset': off, 'size': size}
def blob(*chunks):
    data = bytearray(0x4000)
    for off, payload in chunks:
        data[off:off + len(payload)] = payload
    return bytes(data)
RELA = struct.pack('<QQq', 0x500000, 8, 0x401000)
DATA = blob((0x2000, RELA))
TEXT = sec('.text', 1, 6, 0x400000, 0x2000, 16)

def elf(headers, chunks=()):
    """Synthetic ELF64: section headers at 0x100, given chunks."""
    data = bytearray(0x4000)
    data[:4] = b'\x7fELF'
    struct.pack_into('<Q', data, 40, 0x100)
    struct.pack_into('<HH', data, 58, 64, len(headers))
    for i, h in enumerate(headers):
        struct.pack_into('<IIQQQQIIQQ', data, 0x100 + i * 64,
                         0, h.get('type', 0), h.get('flags', 0),
                         h.get('address', 0), h.get('offset', 0),
                         h.get('size', 0), h.get('link', 0), 0, 1,
                         h.get('entsize', 0))
    for off, payload in chunks:
        data[off:off + len(payload)] = payload
    return bytes(data)

RELA2 = (struct.pack('<QQq', 0x64df480, 8, 0x6355830)
         + struct.pack('<QQq', 0x405000, 8, 0x401000))

def headers(rela_size=48, rela_entsize=24, rela_link=2,
            dynsym_type=11, extra=()):
    return [{},
            {'type': 4, 'flags': 2, 'address': 0x402000,
             'offset': 0x2000, 'size': rela_size, 'link': rela_link,
             'entsize': rela_entsize},
            {'type': dynsym_type, 'flags': 2, 'address': 0x403000,
             'offset': 0x2800, 'size': 24, 'link': 3, 'entsize': 24},
            {'type': 3, 'flags': 2, 'address': 0x404000,
             'offset': 0x2900, 'size': 8},
            {'type': 14, 'flags': 3, 'address': 0x405000,
             'offset': 0x2a00, 'size': 8, 'entsize': 8},
            {'type': 1, 'flags': 6, 'address': 0x400000,
             'offset': 0x3000, 'size': 16}] + list(extra)

def rows(init_type=14, init_flags=3, extra=()):
    return [sec('.rela.dyn', 4, 2, 0x402000, 0x2000, 48),
            sec('.dynsym', 11, 2, 0x403000, 0x2800, 24),
            sec('.dynstr', 3, 2, 0x404000, 0x2900, 8),
            sec('.init_array', init_type, init_flags, 0x405000,
                0x2a00, 8),
            TEXT] + list(extra)

class DispatcherTableSectionExactTests(unittest.TestCase):
    def setUp(self): self.orig = subject.sections
    def tearDown(self): subject.sections = self.orig
    def use(self, secs): subject.sections = lambda data: secs
    def test_valid_read_and_va_to_offset(self):
        self.use([TEXT])
        self.assertEqual(subject.read(DATA, 0x400000, 8), RELA[:8])
        self.assertEqual(subject.va_to_offset(DATA, 0x400004), 0x2004)
    def test_valid_relocations(self):
        self.use(rows())
        rel = subject.relocations(elf(headers(), [(0x2000, RELA2)]))
        self.assertEqual(rel['counts'], {'relative': 2, 'glob_dat': 0,
                                         'jump_slot': 0, 'total': 2})
        self.assertEqual(rel['slots'][0x64df480]['addend'], 0x6355830)
        self.assertEqual(list(rel['init']), [0x405000])
        self.assertEqual(rel['dispatcher_addend'], [])
    def test_read_non_alloc_and_va_non_alloc_refused(self):
        self.use([sec('.debug', 1, 0, 0x400000, 0x2000, 16)])
        with self.assertRaises(ValueError):
            subject.read(DATA, 0x400000, 8)
        with self.assertRaises(ValueError):
            subject.va_to_offset(DATA, 0x400000)
    def test_read_truncated_and_bool_span_refused(self):
        self.use([sec('.text', 1, 6, 0x400000, 0x3ff0, 0x100)])
        with self.assertRaises(ValueError):
            subject.read(DATA, 0x400000, 8)
        with self.assertRaises(ValueError):
            subject.va_to_offset(DATA, 0x400000)
        self.use([TEXT])
        with self.assertRaises(ValueError):
            subject.read(DATA, 0x400000, True)
        with self.assertRaises(ValueError):
            subject.read(DATA, True, 8)
    def test_read_non_alloc_overlap_does_not_block_alloc(self):
        self.use([sec('.debug_info', 1, 0, 0x400000, 0x3000, 16),
                  TEXT])
        self.assertEqual(subject.read(DATA, 0x400000, 8), RELA[:8])
        self.assertEqual(subject.va_to_offset(DATA, 0x400000), 0x2000)
    def test_text_census_missing_duplicate_wrong_refused(self):
        fdes = {subject.DISPATCHER: {'start': subject.DISPATCHER,
                                     'end': subject.DISPATCHER + 16}}
        self.use([])
        with self.assertRaisesRegex(ValueError, 'exactly one .text'):
            subject.text_census(DATA, fdes)
        self.use([sec('.text', 1, 6, 0x400000, 0x3000, 16), TEXT])
        with self.assertRaisesRegex(ValueError, 'exactly one .text'):
            subject.text_census(DATA, fdes)
        self.use([sec('.text', 1, 2, 0x400000, 0x2000, 16)])
        with self.assertRaisesRegex(ValueError, 'unexpected type/flags'):
            subject.text_census(DATA, fdes)
        self.use([sec('.text', 1, 6, 0x400000, 0x3ff0, 0x100)])
        with self.assertRaisesRegex(ValueError, 'runs outside'):
            subject.text_census(DATA, fdes)
    def test_relocations_missing_or_duplicate_init_refused(self):
        data = elf(headers(), [(0x2000, RELA2)])
        self.use([r for r in rows() if r['name'] != '.init_array'])
        with self.assertRaises(ValueError):
            subject.relocations(data)
        self.use(rows(extra=[sec('.init_array', 14, 3, 0x406000,
                                  0x2b00, 8)]))
        with self.assertRaises(ValueError):
            subject.relocations(data)
    def test_relocations_init_wrong_type_or_flags_refused(self):
        data = elf(headers(), [(0x2000, RELA2)])
        self.use(rows(init_type=1))
        with self.assertRaises(ValueError):
            subject.relocations(data)
        self.use(rows(init_flags=2))
        with self.assertRaises(ValueError):
            subject.relocations(data)
    def test_relocations_duplicate_rela_dyn_name_refused(self):
        self.use(rows(extra=[sec('.rela.dyn', 4, 2, 0x407000,
                                  0x2c00, 24)]))
        with self.assertRaises(ValueError):
            subject.relocations(elf(headers(), [(0x2000, RELA2)]))
    def test_relocations_alloc_sht_relr_refused(self):
        hdrs = headers(extra=[{'type': 19, 'flags': 2,
                               'address': 0x408000, 'offset': 0x2d00,
                               'size': 8, 'link': 2, 'entsize': 8}])
        self.use(rows(extra=[sec('.relr.dyn', 19, 2, 0x408000,
                                  0x2d00, 8)]))
        with self.assertRaises(ValueError):
            subject.relocations(elf(hdrs, [(0x2000, RELA2)]))
    def test_relocations_alloc_sht_rel_refused(self):
        hdrs = headers(extra=[{'type': 9, 'flags': 2,
                               'address': 0x408000, 'offset': 0x2d00,
                               'size': 16, 'link': 2, 'entsize': 16}])
        self.use(rows())
        with self.assertRaises(ValueError):
            subject.relocations(elf(hdrs, [(0x2000, RELA2)]))
    def test_relocations_non_alloc_rela_not_counted(self):
        debug = struct.pack('<QQq', 0x500000, 8, 0x401000)
        hdrs = headers(extra=[{'type': 4, 'flags': 0,
                               'address': 0, 'offset': 0x2d00,
                               'size': 24, 'link': 2, 'entsize': 24}])
        self.use(rows())
        rel = subject.relocations(
            elf(hdrs, [(0x2000, RELA2), (0x2d00, debug)]))
        self.assertEqual(rel['counts']['total'], 2)
    def test_relocations_duplicate_slot_in_plt_refused(self):
        dup = struct.pack('<QQq', 0x64df480, 8, 0x1234)
        hdrs = headers(extra=[{'type': 4, 'flags': 2,
                               'address': 0x408000, 'offset': 0x2d00,
                               'size': 24, 'link': 2, 'entsize': 24}])
        self.use(rows(extra=[sec('.rela.plt', 4, 2, 0x408000,
                                  0x2d00, 24)]))
        with self.assertRaises(ValueError):
            subject.relocations(
                elf(hdrs, [(0x2000, RELA2), (0x2d00, dup)]))
    def test_relocations_partial_or_bad_entsize_refused(self):
        self.use(rows())
        with self.assertRaises(ValueError):
            subject.relocations(elf(headers(rela_size=49),
                                    [(0x2000, RELA2)]))
        with self.assertRaises(ValueError):
            subject.relocations(elf(headers(rela_entsize=16),
                                    [(0x2000, RELA2)]))
    def test_relocations_bad_link_or_dynsym_refused(self):
        self.use(rows())
        with self.assertRaises(ValueError):
            subject.relocations(elf(headers(rela_link=99),
                                    [(0x2000, RELA2)]))
        with self.assertRaises(ValueError):
            subject.relocations(elf(headers(dynsym_type=2),
                                    [(0x2000, RELA2)]))
    def test_relocations_symbol_name_out_of_bounds_refused(self):
        # GLOB_DAT for a pinned slot, symbol 0 named past .dynstr
        entry = (struct.pack('<QQq', 0x64e1590, 6, 0)
                 + struct.pack('<QQq', 0x405000, 8, 0x401000))
        sym = struct.pack('<I', 99) + bytes(20)
        self.use(rows())
        with self.assertRaises(ValueError):
            subject.relocations(elf(headers(),
                                    [(0x2000, entry), (0x2800, sym)]))
    def test_malformed_and_missing_field_rows_refused(self):
        bad = sec('.text', 1, 6, '0x400000', 0x2000, 16)
        self.use([bad])
        with self.assertRaises(ValueError):
            subject.read(DATA, 0x400000, 8)
        row = sec('.text', 1, 6, 0x400000, 0x2000, 16)
        del row['flags']
        self.use([row])
        with self.assertRaises(ValueError):
            subject.read(DATA, 0x400000, 8)
        rs = rows(); del rs[3]['flags']
        self.use(rs)
        with self.assertRaises(ValueError):
            subject.relocations(elf(headers(), [(0x2000, RELA2)]))

if __name__ == '__main__':
    unittest.main()
