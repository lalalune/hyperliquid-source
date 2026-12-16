import os
import tempfile
import unittest
from pathlib import Path

from tools.action_wire_variant_methods_115 import DIGEST, TARGET, generate, load


class VariantMethods115Tests(unittest.TestCase):
    def test_inventory_is_digest_bound_and_complete(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = generate(TARGET, Path(tmp))
            self.assertEqual(result['binary_sha256'], DIGEST)
            self.assertEqual(result['entries'], 92)
            self.assertEqual(result['unique_targets'], 92)
            self.assertEqual(result['indirect_call_arms'], 20)
            self.assertEqual(result['zero_byte_local_prefix_arms'], 72)
            self.assertEqual(result['other_prefix_arms'], 0)
            lines = (Path(tmp) / 'arms.tsv').read_text().splitlines()
            self.assertEqual(len(lines), 93)

    def test_wrong_digest_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'wrong.bin'
            path.write_bytes(TARGET.read_bytes() + b'changed')
            with self.assertRaisesRegex(ValueError, 'wrong node #115 digest'):
                load(path)



class ActionWireVariantMethods115ExactShapeTests(unittest.TestCase):
    def test_inexact_inputs_refused(self):
        import importlib.util
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        spec = importlib.util.spec_from_file_location(
            'tool_exact', os.path.join(root, 'tools', 'action_wire_variant_methods_115.py'))
        tool = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(tool)
        with self.assertRaises(ValueError):
            tool.load(123)
        with self.assertRaises(ValueError):
            tool.load('ab')
        with self.assertRaises(ValueError):
            tool.generate(tool.TARGET, 'ab')
        tool._exact_tables()


if __name__ == '__main__':
    unittest.main()
