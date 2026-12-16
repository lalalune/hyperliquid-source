import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'tools'))



class DecimalScaledU64ExactShapeTests(unittest.TestCase):
    def test_inexact_inputs_refused(self):
        import importlib.util
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        __import__('sys').path.insert(0, os.path.join(root, 'tools'))
        spec = importlib.util.spec_from_file_location(
            'tool_exact', os.path.join(root, 'tools', 'decimal_scaled_u64.py'))
        tool = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(tool)
        class _B(bytes):
            pass
        tool._exact_tables()
        with self.assertRaises(ValueError):
            tool.decode(_B(b'\x90'), 0, 0x1000)
        with self.assertRaises(ValueError):
            tool.modrm_length(b'\xc0\xc0', True)
        with self.assertRaises(ValueError):
            tool.Insn(0x1000, 0, 1, 0x90, 0, None, None, 1, 0)
        with self.assertRaises(ValueError):
            tool.Done('ret', True)
        machine = tool.Machine(object())
        with self.assertRaises(ValueError):
            machine.alu(True, True, 1, 32)
        with self.assertRaises(ValueError):
            machine.read(['r', 0], 32)
        self.assertEqual(tool.decode(b'\x90', 0, 0x1000).key, 0x90)
        self.assertEqual(tool.modrm_length(b'\xc0', 0), 1)
        self.assertEqual(machine.alu(0, 1, 2, 32), 3)



if __name__ == '__main__':
    unittest.main()
