import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'tools'))



class H2Framing115StaticExactShapeTests(unittest.TestCase):
    def test_inexact_inputs_refused(self):
        import importlib.util
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        __import__('sys').path.insert(0, os.path.join(root, 'tools'))
        spec = importlib.util.spec_from_file_location(
            'tool_exact', os.path.join(root, 'tools', 'h2_framing_115_static.py'))
        tool = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(tool)
        class _S(str):
            pass
        class _B(bytes):
            pass
        class _L(list):
            pass
        tool._exact_tables()
        with self.assertRaises(ValueError):
            tool.require(1, _S('x'))
        with self.assertRaises(ValueError):
            tool.digest(_B(b'x'))
        with self.assertRaises(ValueError):
            tool.unique(_L([('a', 1)]))
        with self.assertRaises(ValueError):
            tool.native_rows(_S('1000: 90 nop\n'), 0x1000, 0x1001)
        with self.assertRaisesRegex(ValueError, 'exact'):
            tool.analyze(b'x', identity=0)
        self.assertIsNone(tool.require(True, 'x'))
        self.assertEqual(tool.unique([('a', 1)]), {'a': 1})
        rows, joins = tool.native_rows('1000: 90 nop\n', 0x1000, 0x1001)
        self.assertEqual(rows, [(0x1000, b'\x90')])
        self.assertEqual(joins, [])



if __name__ == '__main__':
    unittest.main()
