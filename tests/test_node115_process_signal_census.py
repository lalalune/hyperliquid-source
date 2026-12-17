import importlib.util
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-012-node115-process-signal-census'


class ProcessSignalCensus(unittest.TestCase):
    def test_handler_census_and_corruption_controls(self):
        spec = importlib.util.spec_from_file_location('process_signal_census', PACKET / 'verify.py')
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        self.assertIsNone(module.main())


if __name__ == '__main__':
    unittest.main()
