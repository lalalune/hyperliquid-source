import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import objectlibrary_registry_115 as m

class DefaultSingleton(unittest.TestCase):
    def test_same_holder_and_registrations_visible(self):
        a = m.ObjectLibrary.default()
        a.register()
        b = m.ObjectLibrary.default()
        self.assertIs(a, b)
        self.assertEqual(b.count(), (1, 2))
    def test_fresh_instance_still_independent(self):
        self.assertEqual(m.ObjectLibrary().count(), (0, 0))

if __name__ == "__main__":
    unittest.main()
