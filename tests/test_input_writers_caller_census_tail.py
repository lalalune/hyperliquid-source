import pathlib, struct, sys, types, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1] if len(pathlib.Path(__file__).parents) > 1 else pathlib.Path('.')
sys.path[:0] = [str(ROOT / 'tools'), str(pathlib.Path(__file__).parent)]
# Standalone stubs when repo tool deps are absent (sandbox); no-op in repo.
for name, attrs in [('artifacts', {'ROOT': ROOT}),
                    ('elf_index', {'sections': lambda data: []}),
                    ('fde_extents', {'fde_extents': lambda data: (None, [], None)}),
                    ('foundation_millis', {'decode_export': lambda *a: None})]:
    if name not in sys.modules:
        try:
            __import__(name)
        except Exception:
            mod = types.ModuleType(name)
            for k, v in attrs.items():
                setattr(mod, k, v)
            sys.modules[name] = mod
import input_writers_static as packet

class CallerCensusTailTests(unittest.TestCase):
    def census(self, body, claimed=None):
        old = (packet.sections, packet.fde_extents,
               packet.CENSUS_SUBJECTS, packet.EXPECTED_CALLERS)
        packet.sections = lambda data: [
            {'name': '.text', 'address': 0x400000, 'offset': 0,
             'size': len(body) if claimed is None else claimed}]
        packet.fde_extents = lambda data: (None, [], None)
        packet.CENSUS_SUBJECTS = {0x400010: 'subject'}
        packet.EXPECTED_CALLERS = {'subject': [
            {'site': '0x400000', 'containing_fde': None}]}
        try:
            return packet.caller_census(body)
        finally:
            (packet.sections, packet.fde_extents,
             packet.CENSUS_SUBJECTS, packet.EXPECTED_CALLERS) = old

    def test_truncated_e8_tail_is_not_a_call(self):
        body = b'\xe8' + struct.pack('<i', 11) + b'\xe8\x01\x02'
        result = self.census(body)
        self.assertEqual(result['direct_call_sites']['subject'],
                         [{'site': '0x400000', 'containing_fde': None}])

    def test_claimed_size_beyond_file_bytes(self):
        # Section header claims 100 bytes; file holds a valid call
        # plus a truncated E8 (and a truncated lea) at the real end.
        body = b'\xe8' + struct.pack('<i', 11) + b'\xe8\x01\x48\x8d'
        result = self.census(body, claimed=100)
        self.assertEqual(len(result['direct_call_sites']['subject']), 1)

    def test_lone_truncated_e8(self):
        body = b'\xe8' + struct.pack('<i', 11) + b'\xe8'
        result = self.census(body)
        self.assertEqual(len(result['direct_call_sites']['subject']), 1)

if __name__ == '__main__':
    unittest.main()
