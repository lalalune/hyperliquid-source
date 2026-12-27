"""Exact-type guard for need() in tools/exchange_freeze_115_rust.py."""

import importlib.util as _exact_ilu
import unittest as _exact_unittest
from pathlib import Path as _ExactPath
_exact_spec = _exact_ilu.spec_from_file_location('exchange_freeze_115_rust_exact', _ExactPath(__file__).resolve().parents[1] / 'tools' / 'exchange_freeze_115_rust.py')
TOOL_MOD = _exact_ilu.module_from_spec(_exact_spec)
_exact_spec.loader.exec_module(TOOL_MOD)


class NeedExactTests(_exact_unittest.TestCase):
    def test_need_requires_exact_types(self):
        for condition in (1, 0, 'false', '', None, [1]):
            with self.assertRaisesRegex(TypeError, 'exact bool condition and str message'):
                TOOL_MOD.need(condition, 'checked fact')
        for message in (123, None, b'x'):
            with self.assertRaisesRegex(TypeError, 'exact bool condition and str message'):
                TOOL_MOD.need(True, message)
        TOOL_MOD.need(True, 'checked fact')



class BuildExactPathTests(_exact_unittest.TestCase):
    def test_build_requires_exact_path_types(self):
        import tempfile
        class SubPath(type(_ExactPath())):
            pass
        with tempfile.TemporaryDirectory() as td:
            out = _ExactPath(td) / 'out'
            for rustc, output in (
                ('rustc', out), (b'rustc', out), (None, out),
                (SubPath('rustc'), out),
                (_ExactPath('rustc'), 'out'), (_ExactPath('rustc'), None),
                (_ExactPath('rustc'), SubPath(out)),
            ):
                with self.assertRaisesRegex(TypeError, 'exact Path rustc and output'):
                    TOOL_MOD.build(rustc, output)
            self.assertFalse(out.exists())


if __name__ == '__main__':
    _exact_unittest.main()
