"""RE-003 elf-data-core dec24 w1: exception tables, jump tables and data of registered functions from offline harnesses."""
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-003-node115-elf-data-core-dec24-w1'
NAMES = ('match', 'rebuild', 'register', 'verify')


class ElfDataCoreWave1(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # The packet's modules have common names: import them here and leave sys.modules as it was.
        saved = {n: sys.modules.pop(n) for n in NAMES if n in sys.modules}
        sys.path.insert(0, str(PACKET))
        bytecode, sys.dont_write_bytecode = sys.dont_write_bytecode, True
        try:
            import match
            import verify
        finally:
            sys.path.remove(str(PACKET))
            sys.dont_write_bytecode = bytecode
            for n in NAMES:
                sys.modules.pop(n, None)
            sys.modules.update(saved)
        cls.verify, cls.node = verify, match.Node()
        cls.rows, cls.entries = verify.committed(cls.node)

    def test_manifest(self):
        self.verify.manifest()

    def test_controls(self):
        self.verify.self_test(self.node, self.rows)

    def test_pointer_slots_are_recorded_not_claimed(self):
        slots = self.node.slots
        for e in self.entries:
            if any(e['address'] + at in slots for at in range(e['size'])):
                self.assertIsNotNone(e['relocations'])


if __name__ == '__main__':
    unittest.main()
