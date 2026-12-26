import importlib.util
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-001-composite-teardown-51010-115'
spec = importlib.util.spec_from_file_location('composite_verify_0834', PACKET / 'verify.py')
packet = importlib.util.module_from_spec(spec)
spec.loader.exec_module(packet)

class CallersComplete(unittest.TestCase):
    def rows(self):
        rows = []
        for site, (start, stop) in packet.EXPECTED_CALLERS.items():
            rows.append("%#x\t0x5d51010\t%#x..%#x\tcall" % (site, start, stop))
        start, stop = packet.EXPECTED_TAIL_CALLER
        rows.append("0x5d51aaa\t0x5d51010\t%#x..%#x\tjump" % (start, stop))
        return rows

    def test_duplicate_replacing_omitted_site_rejected(self):
        rows = self.rows()
        self.assertIsNone(packet.callers_mismatch(rows))
        # Duplicating one call row over another keeps 28 rows and every
        # per-row check green; it used to pass with a site missing.
        rows[1] = rows[0]
        self.assertIsNotNone(packet.callers_mismatch(rows))
        # The target column was ignored entirely.
        rows = self.rows()
        rows[0] = rows[0].replace("0x5d51010", "0x5d51011")
        self.assertIsNotNone(packet.callers_mismatch(rows))


if __name__ == '__main__':
    unittest.main()
