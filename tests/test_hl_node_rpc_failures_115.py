import importlib.util
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-011-node115-hl-node-rpc-failures'


class HlNodeRpcFailures(unittest.TestCase):
    def test_target_limits_messages_and_corruption_controls(self):
        spec = importlib.util.spec_from_file_location('hl_node_rpc_failures', PACKET / 'verify.py')
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        self.assertIsNone(module.main())


if __name__ == '__main__':
    unittest.main()
