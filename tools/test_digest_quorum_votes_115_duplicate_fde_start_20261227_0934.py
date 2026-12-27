import pathlib, sys, unittest
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import digest_quorum_votes_115 as m
class T(unittest.TestCase):
    def test_duplicate_target_extent_refused(self):
        fdes = [{"start": m.WALKER, "end": m.WALKER + 0x100},
                {"start": m.WALKER, "end": m.WALKER + 0x200}]
        with self.assertRaisesRegex(ValueError, "duplicate FDE"):
            m.bind(b"", fdes)
if __name__ == "__main__":
    unittest.main()
