"""RE-002 #11390: jemalloc .data.rel.ro/.data windows bind to #115 bytes and RELATIVE addends (offline check)."""
import runpy
import unittest
from pathlib import Path

PACKET = Path(__file__).resolve().parents[1] / "research/work-items/RE-002-node115-jemalloc-data-sections"


class JemallocDataSections(unittest.TestCase):
    def test_offline(self):
        v = runpy.run_path(str(PACKET / "verify.py"))
        self.assertEqual(v["offline"](), dict(windows=3, bytes=1073, relocations=79))


if __name__ == "__main__":
    unittest.main()
