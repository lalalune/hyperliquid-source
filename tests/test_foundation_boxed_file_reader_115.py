"""Base file reader for AbciStateDe (RE-001-node115-foundation-boxed-file-reader)."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_abci_config_readers_115 as base
from replaced_rows import packet_rows

NAME = "RE-001-node115-foundation-boxed-file-reader"


class FoundationBoxedFileReader115(base.AbciObjectPackets115):
    def test_packets(self):
        self.check(NAME, 2, 1592)

    def test_registered_once(self):
        for start in (0x26A3610, 0x422E410):
            w, = packet_rows(base.REPO, [self.windows[start]], NAME)
            self.assertEqual(w["evidence"], "research/work-items/" + NAME + "/records.json")
            self.assertEqual(w["component"], "foundation")


if __name__ == "__main__":
    unittest.main()
