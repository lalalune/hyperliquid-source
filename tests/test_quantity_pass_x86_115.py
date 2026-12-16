import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'tools'))



class QuantityPassX86115ExactShapeTests(unittest.TestCase):
    def test_inexact_inputs_refused(self):
        import importlib.util
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        __import__('sys').path.insert(0, os.path.join(root, 'tools'))
        spec = importlib.util.spec_from_file_location(
            'tool_exact', os.path.join(root, 'tools', 'quantity_pass_x86_115.py'))
        tool = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(tool)
        class _S(str):
            pass
        tool._exact_tables()
        with self.assertRaises(ValueError):
            tool.fdiv(1, 2)
        with self.assertRaises(ValueError):
            tool.fdiv(True, 2.0)
        with self.assertRaises(ValueError):
            tool.sse_arith(_S('add'), True, 0)
        with self.assertRaises(ValueError):
            tool.to_float(True)
        with self.assertRaises(ValueError):
            tool.to_bits(1)
        with self.assertRaises(ValueError):
            tool.decode(lambda va, n: b'\x90' * 16, True)
        with self.assertRaises(ValueError):
            tool.load_image(_S('/nonexistent'))
        self.assertEqual(tool.fdiv(1.0, 2.0), 0.5)
        self.assertEqual(tool.to_bits(1.0), 0x3FF0000000000000)
        self.assertEqual(tool.to_float(0x3FF0000000000000), 1.0)
        self.assertEqual(
            tool.decode(lambda va, n: b'\x90' * 16, 0x1000).op, 'nop')



if __name__ == '__main__':
    unittest.main()
