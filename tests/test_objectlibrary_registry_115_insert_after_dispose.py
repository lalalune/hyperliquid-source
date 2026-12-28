import importlib.util
import pathlib
import sys
import unittest


def _load():
    tools = pathlib.Path(__file__).resolve().parents[1] / "tools"
    if str(tools) not in sys.path:
        sys.path.insert(0, str(tools))
    spec = importlib.util.spec_from_file_location(
        "objectlibrary_registry_115", tools / "objectlibrary_registry_115.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class InsertAfterDisposeTest(unittest.TestCase):
    def test_insert_after_dispose_refused(self):
        m = _load()
        library = m.ObjectLibrary()
        library.insert("MockEnv", "Env", "MockEnvFactory")
        self.assertEqual(library.count(), (1, 1))
        library.dispose()
        self.assertEqual(library.count(), (0, 0))
        with self.assertRaises(ValueError):
            library.insert("Zombie", "Env", "ZombieFactory")
        self.assertEqual(library.count(), (0, 0))

    def test_insert_and_count_before_dispose(self):
        m = _load()
        library = m.ObjectLibrary()
        node = library.insert("MockEnv", "Env", "MockEnvFactory")
        self.assertEqual(node.pattern(), "MockEnv")
        self.assertEqual(library.count(), (1, 1))
        library.dispose()
        self.assertEqual(library.count(), (0, 0))


if __name__ == "__main__":
    unittest.main()
