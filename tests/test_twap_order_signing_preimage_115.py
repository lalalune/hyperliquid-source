import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'tools'))



class TwapOrderSigningPreimage115ExactShapeTests(unittest.TestCase):
    def test_inexact_inputs_refused(self):
        import importlib.util
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        __import__('sys').path.insert(0, os.path.join(root, 'tools'))
        spec = importlib.util.spec_from_file_location(
            'tool_exact', os.path.join(root, 'tools', 'twap_order_signing_preimage_115.py'))
        tool = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(tool)
        class _S(str):
            pass
        class _D(dict):
            pass
        tool._exact_tables()
        row = {'quantity': 1, 'm': 2, 'asset': 3, 'b': 1, 'r': 0,
               't': 1, 'expiry': None, 'nonce': 7,
               'vaultAddress': None, 'name': 'x'}
        with self.assertRaises(ValueError):
            tool.require(1, _S('x'))
        with self.assertRaises(ValueError):
            tool.encode_input(_D(row))
        with self.assertRaises(ValueError):
            tool.expected_suffix(_D(row))
        self.assertIsNone(tool.require(True, 'x'))
        action, suffix = tool.encode_input(row)
        self.assertEqual((len(action), len(suffix)), (512, 48))
        self.assertEqual(tool.expected_suffix(row).hex(),
                         '000000000000000700')



if __name__ == '__main__':
    unittest.main()
