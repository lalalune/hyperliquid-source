import os
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "research/work-items/RE-015-node115-hl-node-xrefs/verify.py"
SPEC = importlib.util.spec_from_file_location("hl_node_xrefs_verify", SCRIPT)
VERIFY = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
SPEC.loader.exec_module(VERIFY)


class HlNodeLiteralReferences(unittest.TestCase):
    def test_target_occurrences_and_direct_references(self):
        self.assertEqual(VERIFY.analyze(), json.loads(VERIFY.OUT.read_text()))



class FoundationHlNodeXrefsExactShapeTests(unittest.TestCase):
    def test_inexact_inputs_refused(self):
        import importlib.util
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        __import__('sys').path.insert(0, os.path.join(root, 'tools'))
        spec = importlib.util.spec_from_file_location(
            'tool_exact', os.path.join(root, 'research', 'work-items', 'RE-015-node115-hl-node-xrefs', 'verify.py'))
        tool = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(tool)
        tool._exact_tables()
        with self.assertRaises(ValueError):
            tool.vaddr_to_offset(True)
        self.assertEqual(tool.vaddr_to_offset(0x2000), 0x1000)



if __name__ == "__main__":
    unittest.main()
