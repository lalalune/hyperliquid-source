"""Controls for the #115 facts behind the owned-name read closures (RE-012-node115-owned-name-reads, #3921).

The harness does not reproduce these closures yet; the tests check only what the packet states about #115.
"""
import contextlib
import importlib.util
import io
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-012-node115-owned-name-reads'


class OwnedNameReads(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location('owned_name_reads_verify', PACKET / 'verify.py')
        cls.m = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.m)
        cls.image = cls.m.base.target()

    def static(self, image=None):
        with contextlib.redirect_stdout(io.StringIO()):
            return self.m.static(image or self.image)

    def test_target_facts(self):
        shape = self.static()
        self.assertEqual(len(shape), 2340)

    def test_wrong_reader_is_rejected(self):
        reads = dict(self.m.READS)
        start, end, lsda, callers, _ = reads['r_2a44610']
        self.m.READS = {**reads, 'r_2a44610': (start, end, lsda, callers, 0x297b760)}
        try:
            with self.assertRaises(ValueError):
                self.static()
        finally:
            self.m.READS = reads

    def test_changed_byte_is_rejected(self):
        raw, fdes, dyn = self.image
        start = self.m.READS['r_2a48550'][0]

        def flipped(va, length):
            data = bytearray(raw(va, length))
            if va <= start + 0x10 < va + length:
                data[start + 0x10 - va] ^= 1
            return bytes(data)
        with self.assertRaises(ValueError):
            self.static((flipped, fdes, dyn))

    def test_wrong_extent_is_rejected(self):
        reads = dict(self.m.READS)
        start, end, lsda, callers, reader = reads['r_2a54310']
        self.m.READS = {**reads, 'r_2a54310': (start, end - 4, lsda, callers, reader)}
        try:
            with self.assertRaises(ValueError):
                self.static()
        finally:
            self.m.READS = reads


if __name__ == '__main__':
    unittest.main()
