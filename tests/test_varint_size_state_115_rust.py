"""Exact-type guard for need() in tools/varint_size_state_115_rust.py."""

import importlib.util as _exact_ilu
import tempfile as _tempfile
import unittest as _exact_unittest
from unittest import mock as _mock
from pathlib import Path as _ExactPath
_exact_spec = _exact_ilu.spec_from_file_location('varint_size_state_115_rust_exact', _ExactPath(__file__).resolve().parents[1] / 'tools' / 'varint_size_state_115_rust.py')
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


class ShaExactBytesTests(_exact_unittest.TestCase):
    def test_sha_requires_exact_bytes(self):
        class BytesSubclass(bytes):
            pass

        for raw in (bytearray(b'abc'), memoryview(b'abc'), BytesSubclass(b'abc')):
            with self.assertRaisesRegex(TypeError, 'sha requires exact bytes'):
                TOOL_MOD.sha(raw)
        self.assertEqual(
            TOOL_MOD.sha(b'abc'),
            'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad',
        )


if __name__ == '__main__':
    _exact_unittest.main()
