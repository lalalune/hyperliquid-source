"""Fail-closed controls for cache_readback_static section readers."""
import hashlib, struct, sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import cache_readback_static as subject

VA = 0x400000

def sec(name='.text', typ=1, flags=6, addr=VA, off=0x1000, size=0x100):
    return {'name': name, 'type': typ, 'flags': flags,
            'address': addr, 'offset': off, 'size': size}

def blob(*chunks):
    data = bytearray(0x4000)
    for off, payload in chunks:
        data[off:off + len(payload)] = payload
    return bytes(data)

def rela_sec(**kw):
    base = dict(name='.rela.dyn', typ=4, flags=2, addr=0x402000,
                off=0x2000, size=24)
    base.update(kw)
    return sec(**base)

RELA = struct.pack('<QQq', subject.SLOT_PTR, 8, subject.CACHE_BASE)
CALL = b'\xe8' + struct.pack('<i', subject.HELPER[0] - (VA + 5))
DATA = blob((0x1000, CALL + b'\xc3' * 0xfb), (0x2000, RELA))

class CacheReadbackSectionExactTests(unittest.TestCase):
    def test_valid_readers(self):
        self.assertEqual(subject.relocations(DATA, [rela_sec()]),
                         [(subject.SLOT_PTR, 8, subject.CACHE_BASE)])
        self.assertEqual(subject.direct_call_census(DATA, [sec()],
                                                    subject.HELPER[0]),
                         [VA])
        self.assertEqual(
            subject.body_sha256(DATA, [sec()], VA, VA + 5),
            hashlib.sha256(CALL).hexdigest())

    def test_duplicate_rela_refused(self):
        shadow = rela_sec(off=0x3000)
        with self.assertRaises(ValueError):
            subject.relocations(DATA, [shadow, rela_sec()])

    def test_rela_tail_not_dropped(self):
        with self.assertRaises(ValueError):
            subject.relocations(DATA, [rela_sec(size=25)])

    def test_rela_wrong_type_refused(self):
        with self.assertRaises(ValueError):
            subject.relocations(DATA, [rela_sec(typ=1)])

    def test_rela_truncated_refused(self):
        with self.assertRaises(ValueError):
            subject.relocations(DATA, [rela_sec(size=24 * 400)])

    def test_missing_rela_refused(self):
        with self.assertRaises(ValueError):
            subject.relocations(DATA, [sec()])

    def test_non_alloc_exec_shadow_refused(self):
        shadow = sec(name='.shadow', flags=4, off=0x2000)
        with self.assertRaises(ValueError):
            subject.direct_call_census(DATA, [sec(), shadow],
                                       subject.HELPER[0])

    def test_nobits_exec_shadow_refused(self):
        shadow = sec(name='.shadow', typ=8, off=0x2000)
        with self.assertRaises(ValueError):
            subject.movabs_census(DATA, [sec(), shadow])

    def test_duplicate_exec_name_refused(self):
        with self.assertRaises(ValueError):
            subject.rip_census(DATA, [sec(), sec(off=0x2000)])

    def test_overlapping_exec_refused(self):
        other = sec(name='.text2', addr=VA + 0x80, off=0x2000)
        with self.assertRaises(ValueError):
            subject.direct_call_census(DATA, [sec(), other],
                                       subject.HELPER[0])

    def test_truncated_exec_refused(self):
        with self.assertRaises(ValueError):
            subject.direct_call_census(DATA, [sec(size=0x4000)],
                                       subject.HELPER[0])

    def test_body_outside_text_refused(self):
        with self.assertRaises(ValueError):
            subject.body_sha256(DATA, [sec()], VA, VA + 0x101)

    def test_body_inverted_refused(self):
        with self.assertRaises(ValueError):
            subject.body_sha256(DATA, [sec()], VA + 5, VA)

    def test_body_duplicate_text_refused(self):
        with self.assertRaises(ValueError):
            subject.body_sha256(DATA, [sec(off=0x2000), sec()], VA, VA + 5)

    def test_duplicate_slot_refused(self):
        data = blob((0x1000, CALL + b'\xc3' * 0xfb), (0x2000, RELA),
                    (0x2018, struct.pack('<QQq', subject.SLOT_PTR, 8,
                                         subject.CACHE_BASE + 8)))
        with self.assertRaises(ValueError):
            subject.relocations(data, [rela_sec(size=48)])

    def test_sht_rel_section_refused(self):
        shadow = rela_sec(name='.rel.dyn', typ=9, off=0x3000, size=16)
        with self.assertRaises(ValueError):
            subject.relocations(DATA, [rela_sec(), shadow])

    def test_other_sht_rela_duplicate_slot_refused(self):
        # A second binding hidden in .rela.plt must refuse, while
        # a distinct .rela.plt slot keeps the census passing.
        plt = rela_sec(name='.rela.plt', off=0x3000)
        dup = blob((0x1000, CALL + b'\xc3' * 0xfb), (0x2000, RELA),
                   (0x3000, struct.pack('<QQq', subject.SLOT_PTR, 8,
                                        subject.CACHE_BASE + 8)))
        with self.assertRaises(ValueError):
            subject.relocations(dup, [rela_sec(), plt])
        ok = blob((0x1000, CALL + b'\xc3' * 0xfb), (0x2000, RELA),
                  (0x3000, struct.pack('<QQq', subject.SLOT_PTR + 8, 8,
                                       subject.CACHE_BASE + 8)))
        self.assertEqual(len(subject.relocations(ok, [rela_sec(), plt])), 1)

if __name__ == '__main__':
    unittest.main()
