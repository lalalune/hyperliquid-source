import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'tools'))



class RmpSignableWindowExactShapeTests(unittest.TestCase):
    def test_inexact_inputs_refused(self):
        import importlib.util
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        __import__('sys').path.insert(0, os.path.join(root, 'tools'))
        spec = importlib.util.spec_from_file_location(
            'tool_exact', os.path.join(root, 'tools', 'rmp_signable_window.py'))
        tool = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(tool)
        class _S(str):
            pass
        class _B(bytes):
            pass
        class _D(dict):
            pass
        class _L(list):
            pass
        tool._exact_tables()
        with self.assertRaises(ValueError):
            tool.printable_runs(_B(b'ab\x00cd'))
        with self.assertRaises(ValueError):
            tool.flatten(_D({'a': 1}), (), [])
        with self.assertRaises(ValueError):
            tool.flatten({'a': 1}, (), _L([]))
        with self.assertRaises(ValueError):
            tool.section_bytes(b'x' * 10,
                               {'.rodata': {'offset': 0, 'size': 2}},
                               _S('.rodata'))
        self.assertEqual(tool.printable_runs(b'ab\x00cd'),
                         [(0, 2), (3, 5)])
        out = []
        tool.flatten({'a': {'b': 1}}, (), out)
        self.assertEqual(out, [(('a', 'b'), 1)])



if __name__ == '__main__':
    unittest.main()
