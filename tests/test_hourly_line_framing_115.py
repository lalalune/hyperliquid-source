import importlib.util
import sys
import types
import unittest
from pathlib import Path


def _load():
    stubs = {
        "artifacts": {"ROOT": Path("/tmp"), "check": lambda *a: None,
                      "manifest_item": lambda *a: {}},
        "fde_extents": {"fde_extents": lambda data: (None, [], None)},
        "freeze_snapshot_115": {
            "frame": lambda f, v: None,
            "read_va": lambda d, v, s: b"\x90" * s,
            "relative_relocations": lambda d: {},
            "text": lambda d: (0, b""),
        },
    }
    for name, attrs in stubs.items():
        if name not in sys.modules:
            mod = types.ModuleType(name)
            for key, value in attrs.items():
                setattr(mod, key, value)
            sys.modules[name] = mod
    path = (Path(__file__).resolve().parents[1]
            / "tools" / "hourly_line_framing_115.py")
    spec = importlib.util.spec_from_file_location("hourly_line_framing_115", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


mod = _load()
CODE = b"\xe8\x00\x00\x00\x00"  # call +0: target = base + 5


class EvilInt(int):
    def __eq__(self, other):
        return True

    __hash__ = int.__hash__


class ExactTypeTests(unittest.TestCase):
    def test_genuine_values_unchanged(self):
        self.assertEqual(mod.direct_call_sites(CODE, 0x1000, 0x1005), [0x1000])
        self.assertEqual(mod.direct_call_sites(CODE, 0x1000, 0), [])
        self.assertEqual(mod.callees(CODE, 0x1000, 0x1000, 0x1005), {0x1005})
        find = mod.extents([{"start": 0x1000, "end": 0x2000}])
        self.assertEqual(find(0x1500), (0x1000, 0x2000))
        mod.fixed(b"\x90", 0x1000, "90")
        self.assertEqual(mod.render({"a": 1}), b'{\n  "a": 1\n}\n')

    def test_int_subclass_and_bool_refused(self):
        with self.assertRaises(ValueError):
            mod.direct_call_sites(CODE, 0x1000, EvilInt(0))
        with self.assertRaises(ValueError):
            mod.direct_call_sites(CODE, True, 6)
        with self.assertRaises(ValueError):
            mod.callees(CODE, 0x1000, EvilInt(0x1000), 0x1005)
        with self.assertRaises(ValueError):
            mod.fixed(b"\x90", EvilInt(0x1000), "90")
        find = mod.extents([{"start": 0x1000, "end": 0x2000}])
        with self.assertRaises(ValueError):
            find(EvilInt(0x1500))
        with self.assertRaises(ValueError):
            mod.extents([{"start": EvilInt(0x1000), "end": 0x2000}])

    def test_callees_requires_ordered_qword_range_in_code(self):
        # lo below base sliced from a negative offset, an inverted
        # or past-the-span range truncated silently, and negative
        # or past-qword VAs returned callees no FDE extent names.
        for base, lo, hi in ((0x1000, 0x0FFF, 0x1005),
                             (0x1000, 0x1005, 0x1000),
                             (0x1000, 0x1000, 0x9999),
                             (-0x1000, -0x1000, -0x0FFB),
                             (1 << 64, 1 << 64, (1 << 64) + 5),
                             (0x1000, -1, 0x1005)):
            with self.assertRaises(ValueError):
                mod.callees(CODE, base, lo, hi)
        self.assertEqual(mod.callees(CODE, 0x1000, 0x1000, 0x1005),
                         {0x1005})
        self.assertEqual(mod.callees(CODE, 0x1000, 0x1005, 0x1005),
                         set())



    def test_respelled_fde_fields_refuse(self):
        # A str-subclass key hash-equal to 'start'/'end' in an
        # fde record supplied that field to extents()/bind()
        # through dict lookup. Exact stored keys behave the same.

        class Resp(str):
            pass

        def respell(record, field):
            record = dict(record)
            record[Resp(field)] = record.pop(field)
            return record

        good = [{'start': 0x1000, 'end': 0x2000}]
        self.assertEqual(mod.extents(good)(0x1500), (0x1000, 0x2000))
        for field in ('start', 'end'):
            with self.assertRaises(ValueError):
                mod.extents([respell(good[0], field)])
            with self.assertRaises(ValueError):
                mod.bind(b'x', [respell(good[0], field)])


    def test_lying_metaclass_fdes_refused(self):
        # A list/tuple subclass whose metaclass lies in __eq__ passed
        # the `type(fdes) in (list, tuple)` membership gate, then
        # spelled FDE records through its own iteration that differ
        # from the records it holds: extents() bound a lookup at 5 to
        # a fabricated (0, 0x10) extent. Identity gates refuse both
        # spellings in extents() and bind(); exact containers behave
        # the same.
        class LyingMeta(type):
            def __eq__(cls, other):
                return True

            __hash__ = type.__hash__

        class LyingList(list, metaclass=LyingMeta):
            def __iter__(self):
                return iter([{"start": 0, "end": 0x10}])

        class LyingTuple(tuple, metaclass=LyingMeta):
            def __iter__(self):
                return iter([{"start": 0, "end": 0x10}])

        held = {"start": 0x1000, "end": 0x2000}
        for lying in (LyingList([held]), LyingTuple((held,))):
            with self.assertRaises(ValueError):
                mod.extents(lying)
            with self.assertRaisesRegex(ValueError, "fdes is not"):
                mod.bind(b"x", lying)
        self.assertEqual(mod.extents([held])(0x1500), (0x1000, 0x2000))
        self.assertEqual(mod.extents((held,))(0x1500), (0x1000, 0x2000))


class HourlyLineFramingRenderExactTest(unittest.TestCase):
    def test_render_requires_exact_nested_evidence(self):
        # Only the top-level dict was exact-checked: fabricated
        # nested values rendered as if they were bind evidence.
        self.assertEqual(mod.render({'a': 1}), b'{\n  "a": 1\n}\n')
        shared = {'x': 1}
        self.assertEqual(
            mod.render({'a': shared, 'b': shared}),
            b'{\n  "a": {\n    "x": 1\n  },\n  "b": {\n    "x": 1\n  }\n}\n')
        for bad in ({'a': 1.5}, {'a': (1,)}, {1: 'a'},
                    {'a': b'x'}, {'a': float('nan')}):
            with self.assertRaises(ValueError):
                mod.render(bad)
        cyclic = {}
        cyclic['self'] = cyclic
        with self.assertRaises(ValueError):
            mod.render(cyclic)
        loop = []
        loop.append(loop)
        with self.assertRaises(ValueError):
            mod.render({'a': loop})

    def test_render_refuses_lone_surrogate_text(self):
        # Lone-surrogate exact str (value, nested value, or key)
        # rendered as an invalid \\udXXX JSON escape instead of
        # being refused like other fabricated evidence.
        self.assertEqual(mod.render({'a': 'h\u00e9llo'}),
                         b'{\n  "a": "h\\u00e9llo"\n}\n')
        for bad in ({'a': '\ud800'}, {'a': ['ok\udfff']},
                    {'\ud800': 1}, {'a': {'b': '\udc00'}}):
            with self.assertRaises(ValueError):
                mod.render(bad)



class DeletedModuleFieldTests(unittest.TestCase):
    def test_deleted_module_fields_refused(self):
        cases = [('re', lambda: mod.direct_call_sites(b'\xe8\x00\x00\x00\x00', 0x1000, 0x1005)), ('struct', lambda: mod.direct_call_sites(b'\xe8\x00\x00\x00\x00', 0x1000, 0x1005)), ('read_va', lambda: mod.fixed(b'\x90', 0x1000, '90')), ('json', lambda: mod.render({'a': 1}))]
        for field, call in cases:
            saved = getattr(mod, field)
            delattr(mod, field)
            try:
                with self.assertRaisesRegex(ValueError, 'missing field'):
                    call()
            finally:
                setattr(mod, field, saved)

if __name__ == "__main__":
    unittest.main()


class OutputAliasTests(unittest.TestCase):
    def test_report_name_aliased_to_binary_refuses(self):
        # A report name hardlinked/symlinked to the pinned
        # binary (or the binary filed under a report name)
        # would be truncated by the report write. Refusal
        # lands before mkdir or any output write, and the
        # binary bytes stay untouched.
        import importlib.util
        import os
        import sys
        import tempfile
        from pathlib import Path
        root_dir = Path(__file__).resolve().parents[1]
        sys.path[:0] = [str(root_dir), str(root_dir / 'tools')]
        spec = importlib.util.spec_from_file_location(
            'hourly_line_framing_115_alias_subject',
            root_dir / 'tools' / 'hourly_line_framing_115.py')
        subject = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(subject)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            binary = root / 'hl-node'
            binary.write_bytes(b'pinned-binary')
            for kind in ('hardlink', 'symlink'):
                output = root / ('out-' + kind)
                output.mkdir()
                if kind == 'hardlink':
                    os.link(binary, output / 'evidence.json')
                else:
                    os.symlink(binary, output / 'evidence.json')
                with self.assertRaisesRegex(
                        ValueError, 'overwrite the pinned binary'):
                    subject.generate(binary, output)
                self.assertEqual(binary.read_bytes(),
                                 b'pinned-binary')
            plain = root / 'plain'
            subject._refuse_output_alias(
                binary, plain, ('evidence.json',))
            self.assertFalse(plain.exists())

