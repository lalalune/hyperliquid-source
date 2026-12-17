import runpy
from pathlib import Path
import unittest

PACKET = Path(__file__).resolve().parents[1] / "research/work-items/RE-002-node115-secp-copy-names/names.py"


class SecpCopyNames(unittest.TestCase):
    def test_labels_follow_the_source_link(self):
        runpy.run_path(str(PACKET))["verify"]()


if __name__ == "__main__":
    unittest.main()
