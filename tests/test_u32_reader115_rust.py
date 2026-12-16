"""Compile and compare the bounded u32 reader reconstruction."""
import os
from pathlib import Path
import shutil
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import u32_reader115_rust as reader


class U32ReaderRustTests(unittest.TestCase):
    def test_compiled_reader(self):
        rustc = os.environ.get('RUSTC') or shutil.which('rustc')
        if not rustc:
            self.skipTest('Rust compiler with the Linux x86-64 target required')
        result = reader.verify(ROOT / 'artifacts/node/115/hl-node', rustc)
        self.assertEqual(result['cases'], 18600)
        self.assertEqual(result['evaluations'], 148800)
        self.assertEqual(result['mismatches'], 0)
        self.assertEqual(result['transcript_sha256'],
                         '99303a883c2ac9fecd38312cfd952cb5745958d94fcb0394e8bcb9a0f3390ed2')



class U32Reader115RustExactShapeTests(unittest.TestCase):
    def test_inexact_inputs_refused(self):
        import importlib.util
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        spec = importlib.util.spec_from_file_location(
            'tool_exact', os.path.join(root, 'tools', 'u32_reader115_rust.py'))
        tool = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(tool)
        with self.assertRaises(ValueError):
            tool.expected(b'', True, tool.MAX, 0)
        with self.assertRaises(ValueError):
            tool.expected('ab', 0, 0, 19)
        with self.assertRaises(ValueError):
            tool.expected(b'\x01', 0, True, 19)
        with self.assertRaises(ValueError):
            tool.native_record('ab')
        with self.assertRaises(ValueError):
            tool.compile_probe(123, 456, 789)
        with self.assertRaises(ValueError):
            tool.own_machine(123)
        with self.assertRaises(ValueError):
            tool.evaluate('ab', b'\x01', 0, 0, 19, 0)
        self.assertEqual(tool.expected(b'\x01', 0, 0, 19),
                         [18, 1, 0, 0, 1, 0, 19])
        tool._exact_tables()


if __name__ == '__main__':
    unittest.main()
