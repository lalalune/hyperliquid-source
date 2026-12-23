"""Exact field-key controls for tools/take_record_4e420_115.py."""
import importlib.util
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def load():
    spec = importlib.util.spec_from_file_location(
        "take_record_4e420_115",
        ROOT / "tools" / "take_record_4e420_115.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class Key(str):
    pass


def respell(obj, name):
    obj.__dict__[Key(name)] = obj.__dict__.pop(name)


class FieldKeyExactTests(unittest.TestCase):
    def test_move_assign_respelled_or_deleted_fields_refuse(self):
        m = load()
        for name in ("value", "flags", "pointer"):
            src = m.Record(7, 3, "ptr")
            respell(src, name)
            with self.subTest(field=name):
                with self.assertRaisesRegex(m.ModelError, "missing field"):
                    m.move_assign(m.Record(), src, lambda p: None)
        src = m.Record(7, 3, "ptr")
        del src.value
        with self.assertRaisesRegex(m.ModelError, "missing field"):
            m.move_assign(m.Record(), src, lambda p: None)
        dest = m.Record(1, 1, "old")
        respell(dest, "pointer")
        with self.assertRaisesRegex(m.ModelError, "missing field"):
            m.move_assign(dest, m.Record(7, 3, "ptr"), lambda p: None)
        # Exact keys still move, deleting the old pointer.
        deleted = []
        dest, src = m.Record(1, 1, "old"), m.Record(7, 3, "ptr")
        m.move_assign(dest, src, deleted.append)
        self.assertEqual((dest.value, dest.flags, dest.pointer),
                         (7, 3, "ptr"))
        self.assertEqual((src.value, src.flags, src.pointer), (0, 0, None))
        self.assertEqual(deleted, ["old"])

    def test_run_respelled_source_fields_refuse_before_acquire(self):
        m = load()
        calls = []

        def callee(*args):
            calls.append(args)

        for name in ("slot", "guard"):
            source = m.Source(slot="slot-obj")
            respell(source, name)
            with self.subTest(field=name):
                with self.assertRaisesRegex(m.ModelError, "missing field"):
                    m.run(m.Record(), source, callee, callee, callee,
                          callee, callee, callee, callee)
        self.assertEqual(calls, [])
        # Exact keys still take the slot.
        def fill(temp, slot):
            temp.value, temp.flags, temp.pointer = 7, 3, "ptr"

        out, source = m.Record(), m.Source(slot="slot-obj")
        result = m.run(out, source, callee, callee, fill, callee,
                       callee, callee, callee)
        self.assertIs(result, out)
        self.assertEqual((out.value, out.flags, out.pointer),
                         (7, 3, "ptr"))
        self.assertIsNone(source.slot)


if __name__ == "__main__":
    unittest.main()
