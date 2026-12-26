import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import encrypted_fs_factory_115 as m

class RegisteredFail(unittest.TestCase):
    def test_failure_returns_slot_contents(self):
        old = m.EncryptedFileSystemImpl(m.SharedPtr(), m.SharedPtr())
        slot = m.OutSlot(old)
        err = ["orig"]
        result = m.create_registered_encrypted_fs(slot, err, fail=True)
        self.assertIs(result, old)
        self.assertIs(slot.current, old)
        self.assertFalse(old.destroyed)
        self.assertEqual(err, ["Status(error)"])
    def test_failure_empty_slot_still_none(self):
        err = ["orig"]
        self.assertIsNone(
            m.create_registered_encrypted_fs(m.OutSlot(), err, fail=True))
    def test_success_replaces_slot(self):
        old = m.EncryptedFileSystemImpl(m.SharedPtr(), m.SharedPtr())
        slot = m.OutSlot(old)
        err = ["orig"]
        result = m.create_registered_encrypted_fs(slot, err)
        self.assertIs(result, slot.current)
        self.assertIsNot(result, old)
        self.assertTrue(old.destroyed)
        self.assertEqual(err, ["orig"])

if __name__ == "__main__":
    unittest.main()
