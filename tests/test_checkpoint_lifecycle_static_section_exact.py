"""Fail-closed controls for checkpoint_lifecycle_static readers."""
import struct, sys, types, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
try:
    import capstone  # noqa: F401
except ModuleNotFoundError:
    # Section readers do not decode; stub only the import surface.
    capstone = types.ModuleType('capstone')
    capstone.__version__ = '5.0.7'
    const = types.ModuleType('capstone.x86_const')
    const.X86_OP_IMM = 2
    const.X86_OP_MEM = 3
    const.X86_REG_RIP = 41
    capstone.x86_const = const
    sys.modules['capstone'] = capstone
    sys.modules['capstone.x86_const'] = const
import checkpoint_lifecycle_static as subject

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

class CheckpointSectionExactTests(unittest.TestCase):
    def setUp(self): self.orig = subject.sections
    def tearDown(self): subject.sections = self.orig
    def use(self, secs): subject.sections = lambda data: secs
    def test_valid_relocations(self):
        self.use([sec(), TEXT])
        self.assertEqual(subject._relocations(DATA),
                         {0x500000: (8, 0x401000)})
    def test_valid_mapping_read(self):
        self.use([sec(), TEXT])
        _, read = subject.mapping(DATA)
        self.assertEqual(read(0x400000, 8), (0x2000, RELA[:8]))
    def test_missing_or_duplicate_rela_refused(self):
        self.use([])
        with self.assertRaises(ValueError): subject._relocations(DATA)
        self.use([sec(off=0x3000), sec()])
        with self.assertRaises(ValueError): subject._relocations(DATA)
    def test_rela_wrong_type_or_non_alloc_refused(self):
        self.use([sec(typ=1)])
        with self.assertRaises(ValueError): subject._relocations(DATA)
        self.use([sec(flags=0)])
        with self.assertRaises(ValueError): subject._relocations(DATA)
    def test_rela_truncated_or_partial_entry_refused(self):
        self.use([sec(size=24 * 400)])
        with self.assertRaises(ValueError): subject._relocations(DATA)
        self.use([sec(size=25)])
        with self.assertRaises(ValueError): subject._relocations(DATA)
    def test_duplicate_slot_refused(self):
        data = blob((0x2000, RELA),
                    (0x2018, struct.pack('<QQq', 0x500000, 8, 0x402000)))
        self.use([sec(size=48)])
        with self.assertRaises(ValueError): subject._relocations(data)
    def test_sht_rel_section_refused(self):
        self.use([sec(), sec('.rel.dyn', 9, 2, 0x403000, 0x3000, 16)])
        with self.assertRaises(ValueError): subject._relocations(DATA)
    def test_mapping_non_alloc_section_refused(self):
        self.use([sec('.debug', 1, 0, 0x400000, 0x2000, 16)])
        _, read = subject.mapping(DATA)
        with self.assertRaises(ValueError): read(0x400000, 8)
    def test_mapping_truncated_section_refused(self):
        self.use([sec('.text', 1, 6, 0x400000, 0x3ff0, 0x100)])
        _, read = subject.mapping(DATA)
        with self.assertRaises(ValueError): read(0x400000, 8)
    def test_mapping_bool_or_negative_span_refused(self):
        self.use([TEXT])
        _, read = subject.mapping(DATA)
        with self.assertRaises(ValueError): read(0x400000, True)
        with self.assertRaises(ValueError): read(0x400000, -1)
if __name__ == '__main__':
    unittest.main()
