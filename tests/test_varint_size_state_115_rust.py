import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'tools'))



class VarintSizeState115RustExactShapeTests(unittest.TestCase):
    def test_inexact_inputs_refused(self):
        import importlib.util
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        __import__('sys').path.insert(0, os.path.join(root, 'tools'))
        spec = importlib.util.spec_from_file_location(
            'tool_exact', os.path.join(root, 'tools', 'varint_size_state_115_rust.py'))
        tool = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(tool)
        class _S(str):
            pass
        class _B(bytes):
            pass
        tool._exact_tables()
        with self.assertRaises(ValueError):
            tool.need(1, 'x')
        with self.assertRaises(ValueError):
            tool.need(False, _S('x'))
        with self.assertRaises(ValueError):
            tool.sha(_B(b'abc'))
        self.assertIsNone(tool.need(True, 'x'))
        self.assertEqual(tool.sha(b'abc')[:16], 'ba7816bf8f01cfea')



if __name__ == '__main__':
    unittest.main()
