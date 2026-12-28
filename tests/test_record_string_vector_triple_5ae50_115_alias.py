import importlib.util
import pathlib
import unittest


def _load():
    path = (pathlib.Path(__file__).resolve().parents[1] / "tools"
            / "record_string_vector_triple_5ae50_115.py")
    spec = importlib.util.spec_from_file_location(
        "record_string_vector_triple_5ae50_115", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _null_vec():
    return {"elems": [], "begin": None, "cap": None}


class RecordVectorAliasTest(unittest.TestCase):
    def test_aliased_vector_or_record_refuses(self):
        m = _load()
        vec = {"elems": [(False, 20)], "begin": 0x1000,
               "cap": 0x1020}
        rec = {"v50": vec, "v38": vec, "v08": _null_vec()}
        with self.assertRaises(ValueError):
            m.destroy({"records": [rec], "begin": 0x2000,
                       "cap": 0x2070})
        rec = {"v50": vec, "v38": _null_vec(), "v08": _null_vec()}
        with self.assertRaises(ValueError):
            m.destroy({"records": [rec, rec], "begin": 0x2000,
                       "cap": 0x20E0})

    def test_distinct_vectors_control(self):
        m = _load()
        def vec():
            return {"elems": [(False, 20)], "begin": 0x1000,
                    "cap": 0x1020}
        rec = {"v50": vec(), "v38": vec(), "v08": _null_vec()}
        self.assertEqual(
            m.destroy({"records": [rec], "begin": 0x2000,
                       "cap": 0x2070}),
            [("free", 21), ("free_span", 32),
             ("free", 21), ("free_span", 32),
             ("free_span", 0x70)])


if __name__ == "__main__":
    unittest.main()
