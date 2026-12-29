import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from rot13_factory_115 import create_cipher

class TestCreateCipherReload(unittest.TestCase):
    def test_noncallable_destroy_lookup_reloads_slot(self):
        sentinel = object()
        slot = []
        class Old:
            @property
            def destroy(self):
                slot[0] = sentinel
                return 42  # non-callable: no destructor runs
        old = Old(); slot.append(old)
        returned, returned_old = create_cipher("ROT13:16", slot)
        self.assertIs(returned_old, old)
        self.assertIs(returned, slot[0])
        self.assertIs(returned, sentinel)
    def test_plain_old_still_returns_new_cipher(self):
        slot = [object()]
        returned, _ = create_cipher("ROT13:16", slot)
        self.assertIs(returned, slot[0])
        self.assertEqual(returned.block_size, 16)

if __name__ == "__main__":
    unittest.main()
