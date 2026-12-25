"""Base file reader for AbciStateDe (RE-001-node115-foundation-boxed-file-reader)."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_abci_config_readers_115 as base
<<<<<<< HEAD
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from packet_files import packet_row  # noqa: E402
=======
from replaced_rows import packet_rows
>>>>>>> origin/main

NAME = "RE-001-node115-foundation-boxed-file-reader"


class FoundationBoxedFileReader115(base.AbciObjectPackets115):
    def test_packets(self):
        self.check(NAME, 2, 1592)

    def test_registered_once(self):
        for start in (0x26A3610, 0x422E410):
<<<<<<< HEAD
            w = self.windows[start]
            self.assertEqual(packet_row(w, NAME)["evidence"], "research/work-items/" + NAME + "/records.json")
=======
            w, = packet_rows(base.REPO, [self.windows[start]], NAME)
            self.assertEqual(w["evidence"], "research/work-items/" + NAME + "/records.json")
>>>>>>> origin/main
            self.assertEqual(w["component"], "foundation")


if __name__ == "__main__":
    unittest.main()
