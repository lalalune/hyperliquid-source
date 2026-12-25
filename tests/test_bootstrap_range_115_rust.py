"""Exact-type guard for need() and pinned-rustc ordering in tools/bootstrap_range_115_rust.py."""

import importlib.util as _exact_ilu
import tempfile as _tempfile
import unittest as _exact_unittest
from pathlib import Path as _ExactPath
from unittest import mock as _mock
_exact_spec = _exact_ilu.spec_from_file_location('bootstrap_range_115_rust_exact', _ExactPath(__file__).resolve().parents[1] / 'tools' / 'bootstrap_range_115_rust.py')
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

    def test_need_rejects_lone_surrogate_message(self):
        # Exact str, but unrenderable: silently passed when the fact
        # held, and the ValueError crashed UTF-8 encoding when it did
        # not. Both must refuse with a static, encodable TypeError.
        for ok in (True, False):
            with self.assertRaisesRegex(TypeError, 'lone surrogates'):
                TOOL_MOD.need(ok, '\ud800bad')
        TOOL_MOD.need(True, 'checked fact \u00e9')
        with self.assertRaisesRegex(ValueError, 'checked fact'):
            TOOL_MOD.need(False, 'checked fact \u00e9')


class PinnedRustcOrderTests(_exact_unittest.TestCase):
    def test_wrong_rustc_refused_before_output_created(self):
        # The pinned-compiler check ran after the output directory was
        # created and the native freeze replayed, so a wrong compiler
        # left a partial output that every retry then refused as
        # 'output must be new' even after fixing the compiler path.
        with _tempfile.TemporaryDirectory() as td:
            output = _ExactPath(td) / 'out'
            with _mock.patch.object(TOOL_MOD.subprocess, 'run') as run, \
                    _mock.patch.object(TOOL_MOD.subprocess, 'check_output',
                                       return_value='rustc 1.80.0 (000000000 2024-01-01)'):
                with self.assertRaisesRegex(ValueError, 'pinned compiler required'):
                    TOOL_MOD.build(_ExactPath('rustc'), output)
            run.assert_not_called()
            self.assertFalse(output.exists())


if __name__ == '__main__':
    _exact_unittest.main()
