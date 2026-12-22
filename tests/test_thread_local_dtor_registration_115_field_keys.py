"""Exact registry/key field keys for thread_local_dtor_registration_115."""
import importlib.util
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def load():
    spec = importlib.util.spec_from_file_location(
        "thread_local_dtor_registration_115",
        ROOT / "tools" / "thread_local_dtor_registration_115.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class S(str):
    pass


def respell(obj, field):
    obj.__dict__[S(field)] = obj.__dict__.pop(field)


class FieldKeyTests(unittest.TestCase):
    def test_deleted_and_respelled_fields_refuse(self):
        m = load()
        for field in ("guard", "capacity", "entries", "key"):
            for mode in ("delete", "respell"):
                reg = m.DtorRegistry()
                if mode == "delete":
                    del reg.__dict__[field]
                else:
                    respell(reg, field)
                with self.subTest(field=field, mode=mode):
                    with self.assertRaisesRegex(ValueError,
                                                "missing field"):
                        reg.register_dtor(1, lambda t: None)
        for field in ("key", "setspecific_calls", "spare_keys_deleted"):
            reg = m.DtorRegistry()
            del reg.key.__dict__[field]
            with self.subTest(key_field=field):
                with self.assertRaisesRegex(ValueError, "missing field"):
                    reg.register_dtor(1, lambda t: None)
                self.assertEqual(reg.guard, 0)
                self.assertEqual(reg.entries, [])
        reg = m.DtorRegistry()
        del reg.__dict__["entries"]
        with self.assertRaisesRegex(ValueError, "missing field"):
            reg.run_dtors()
        key = m.KeyState()
        respell(key, "key")
        with self.assertRaisesRegex(ValueError, "missing field"):
            key.enable()
        # Exact fields still register and drain; the fast path
        # reads no registry field.
        reg = m.DtorRegistry()
        seen = []
        reg.register_dtor("A", lambda t: seen.append(t))
        self.assertEqual(reg.run_dtors()[0][1], "A")
        self.assertEqual(seen, ["A"])
        reg = m.DtorRegistry()
        del reg.__dict__["guard"]
        self.assertEqual(
            reg.register_dtor(1, 2, impl_present=True)[0], "fast-path")


if __name__ == "__main__":
    unittest.main()
