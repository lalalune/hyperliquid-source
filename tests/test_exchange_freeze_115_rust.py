"""Exact-type guard for need() and compiler-first build() in exchange_freeze_115_rust."""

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


class BuildCompilerFirstTests(_exact_unittest.TestCase):
    def test_wrong_rustc_refused_before_output_created(self):
        import tempfile
        from unittest import mock
        with tempfile.TemporaryDirectory() as folder:
            output = _ExactPath(folder) / 'out'
            with mock.patch.object(TOOL_MOD.subprocess, 'run') as run, \
                    mock.patch.object(TOOL_MOD.subprocess, 'check_output',
                                      return_value='rustc 1.0.0 (x)'):
                with self.assertRaisesRegex(ValueError, 'pinned compiler required'):
                    TOOL_MOD.build(_ExactPath('/bin/rustc'), output)
            run.assert_not_called()
            self.assertFalse(output.exists())


if __name__ == '__main__':
    _exact_unittest.main()
