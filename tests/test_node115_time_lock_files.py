"""Target-bound evidence for time-lock filename collection; no capture execution."""
import os
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-001-node115-time-lock-files'


def load(name):
    spec = importlib.util.spec_from_file_location('time_lock_files_' + name, PACKET / (name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class TimeLockFilesTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.v = load('verify')
        cls.data = cls.v.TARGET.read_bytes()
        if cls.data.startswith(b'version https://git-lfs'):
            raise unittest.SkipTest('pinned node115 LFS input not materialized')

    def test_complete_exports_and_call_data_bindings(self):
        result = self.v.build(self.data)
        self.assertEqual(result, json.loads((PACKET / 'records.json').read_text()))
        self.assertEqual(result['measured_bytes'], 3614)
        self.assertEqual([(r['role'],r['instructions']) for r in result['bodies']],
                         [('collector',244),('caller',459),('directory',124)])
        self.assertEqual(result['dynamic_imports'][0]['symbol']['name'], 'bcmp')

    def test_semantic_corruptions_below_integrity_guards(self):
        result = self.v.controls(self.data)
        self.assertEqual(result, json.loads((PACKET / 'controls.json').read_text()))
        self.assertEqual(len(result['rejected']), 73)
        self.assertFalse(result['survived'])

    def test_independent_integrity_guards(self):
        v = self.v
        changed = bytearray(self.data)
        changed[v.Image(changed).off(0x5961a30)] ^= 1
        with self.assertRaisesRegex(ValueError, 'wrong node115'):
            v.build(changed)
        with self.assertRaisesRegex(ValueError, 'body digest'):
            v.observe(changed)
        with self.assertRaisesRegex(ValueError, 'export bytes'):
            v.observe(changed, body_hashes=False)
        with self.assertRaisesRegex(ValueError, 'wrong node115'):
            v.build(self.data[:-1])

    def test_ascii_overflow_and_in_place_geometry(self):
        result = load('algebra').verify(self.data)
        self.assertEqual(result, json.loads((PACKET / 'algebra.json').read_text()))
        self.assertEqual(len(result['decimal_boundary_steps']), 70)
        self.assertEqual(result['in_place_geometry_cases'], 8256)
        self.assertEqual(len(result['counterfacts']), 5)



class Node115TimeLockFilesExactShapeTests(unittest.TestCase):
    def test_inexact_inputs_refused(self):
        import importlib.util
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        __import__('sys').path.insert(0, os.path.join(root, 'tools'))
        spec = importlib.util.spec_from_file_location(
            'tool_exact', os.path.join(root, 'research', 'work-items', 'RE-001-node115-time-lock-files', 'verify.py'))
        tool = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(tool)
        class _B(bytes):
            pass
        class _D(dict):
            pass
        class _S(str):
            pass
        tool._exact_tables()
        with self.assertRaises(ValueError):
            tool.sha(_B(b'abcd'))
        with self.assertRaises(ValueError):
            tool.require(_S('yes'), _S('msg'))
        with self.assertRaises(ValueError):
            tool.encoded(_D({'a': 1}))
        with self.assertRaisesRegex(ValueError, 'must be an exact bool'):
            tool.observe(b'abcd', body_hashes=1)
        self.assertEqual(tool.sha(b'abcd'), tool.sha(b'abcd'))
        self.assertIsNone(tool.require(True, 'msg'))
        self.assertEqual(tool.encoded({'a': 1}), '{\n  "a": 1\n}\n')



if __name__ == '__main__':
    unittest.main()
