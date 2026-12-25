"""RE-003 elf-data-core dec24 w2: unwind records of registered functions from offline harnesses."""
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-003-node115-elf-data-core-dec24-w2'
NAMES = ('match', 'rebuild', 'register', 'verify', 'frames')


class ElfDataCoreWave2(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # The packet's modules have common names: import them here and leave sys.modules as it was.
        saved = {n: sys.modules.pop(n) for n in NAMES if n in sys.modules}
        before = list(sys.path)
        sys.path.insert(0, str(PACKET))
        bytecode, sys.dont_write_bytecode = sys.dont_write_bytecode, True
        try:
            import frames
            import verify
        finally:
            sys.path[:] = before
            sys.dont_write_bytecode = bytecode
            for n in NAMES:
                sys.modules.pop(n, None)
            sys.modules.update(saved)
        cls.verify, cls.node = verify, frames.Node()
        cls.rows, cls.entries = verify.committed(cls.node)

    def test_manifest(self):
        self.verify.manifest()

    def test_controls(self):
        self.verify.self_test(self.node, self.rows)

    def test_windows_are_whole_records(self):
        self.assertEqual(sum(e['size'] for e in self.entries), sum(len(r[1]) for r in self.rows))


if __name__ == '__main__':
    unittest.main()
