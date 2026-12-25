"""Standalone tests: exact-int inputs in re015_build_selection_115."""
import enum
import importlib.util
import pathlib
import sys
import types
import unittest

# The tool imports ELF helpers at module level; stub them so this test
# exercises only the pure model helpers below.
for _name in ("elf_index", "fde_extents"):
    _stub = types.ModuleType(_name)
    _stub.sections = lambda *a, **k: None
    _stub.unwind_index = lambda *a, **k: None
    _stub.eh_frame_records = lambda *a, **k: None
    sys.modules.setdefault(_name, _stub)

_PATH = (pathlib.Path(__file__).resolve().parents[1]
         / "tools" / "re015_build_selection_115.py")
_spec = importlib.util.spec_from_file_location("re015_build_selection_115", _PATH)
mod = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(mod)


class Delimiter(enum.IntEnum):
    SPACE = 32


class ExactIntTest(unittest.TestCase):
    def test_plain_int_still_works(self):
        self.assertEqual(mod.ascii_trim_split(b" a b ", 32), [b"a", b"b"])
        secs = [{"type": 1, "flags": 2, "address": 0x1000,
                 "size": 0x100, "offset": 0x400}]
        self.assertEqual(mod.file_offset(secs, 0x1000, 1), 0x400)

    def test_bool_delimiter_rejected(self):
        with self.assertRaises(ValueError):
            mod.ascii_trim_split(b"a\x01b", True)

    def test_int_subclass_delimiter_rejected(self):
        with self.assertRaises(ValueError):
            mod.ascii_trim_split(b"a b", Delimiter.SPACE)

    def test_bool_address_and_size_rejected(self):
        secs = [{"type": 1, "flags": 2, "address": 0x1000,
                 "size": 0x100, "offset": 0x400}]
        with self.assertRaises(ValueError):
            mod.file_offset(secs, 0x1000, True)
        with self.assertRaises(ValueError):
            mod.file_offset(secs, True, 1)



import ast as _ast
from pathlib import Path as _Path
import unittest as _ut


def _load_require():
    # Extract require() by AST: importing the verifier may run it
    # against the materialised hl-node artifact.
    src = (_Path(__file__).resolve().parents[1] / "tools" / "re015_build_selection_115.py").read_text()
    tree = _ast.parse(src)
    nodes = [n for n in tree.body
             if isinstance(n, _ast.FunctionDef) and n.name == "require"]
    assert len(nodes) == 1
    ns = {"get": lambda data, secs, va, size: b'a' * size}
    exec(compile(_ast.Module(body=nodes, type_ignores=[]), "re015_build_selection_115.py", "exec"), ns)
    return ns


class RequireExactTests(_ut.TestCase):
    def test_require_exact(self):
        ns = _load_require()
        for args in [(bytearray(b'ab'), [], 0x1000, b'a'), (b'ab', [], True, b'a'), (b'ab', [], 0x1000, bytearray(b'a')), (b'ab', [], 0x1000, b''), (b'ab', [], 0x1000, '61')]:
            with self.assertRaisesRegex(ValueError, "exact"):
                ns["require"](*args)
        self.assertEqual(ns['require'](b'ab', [], 0x1000, b'a'), b'a')


class DeletedModuleFieldTests(unittest.TestCase):
    def test_deleted_module_fields_refused(self):
        for field, call in (
                ('FUNCTIONS', lambda: mod.collect(b'')),
                ('TRANSFERS', lambda: mod.collect(b'')),
                ('WINDOWS', lambda: mod.collect(b'')),
                ('SHA94', lambda: mod.historical_compare(b'', b'')),
                ('SHA115', lambda: mod.historical_compare(b'', b''))):
            saved = getattr(mod, field)
            delattr(mod, field)
            try:
                with self.assertRaisesRegex(ValueError, 'missing field'):
                    call()
            finally:
                setattr(mod, field, saved)


if __name__ == "__main__":
    unittest.main()
