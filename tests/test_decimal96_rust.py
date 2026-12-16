import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'tools'))



class Decimal96RustExactShapeTests(unittest.TestCase):
    def test_inexact_inputs_refused(self):
        import importlib.util
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        __import__('sys').path.insert(0, os.path.join(root, 'tools'))
        spec = importlib.util.spec_from_file_location(
            'tool_exact', os.path.join(root, 'tools', 'decimal96_rust.py'))
        tool = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(tool)
        class _B(bytes):
            pass
        tool._exact_tables()
        with self.assertRaises(ValueError):
            tool.controls(_B(b'\x00' * 64))
        with self.assertRaises(ValueError):
            tool.build([])
        with self.assertRaises(ValueError):
            tool.build('args')



if __name__ == '__main__':
    unittest.main()
