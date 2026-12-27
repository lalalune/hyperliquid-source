"""collect() must refuse an out-of-root artifact before creating the packet.

Regression: collect() created the packet directory first and only then
resolved the artifact relative to ROOT, so --collect with a valid binary
outside the repository raised ValueError after mkdir, leaving an empty
packet directory that blocked every retry with FileExistsError.
"""
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import node115_rlp_flag_pair as evidence


class CollectArtifactOutsideRoot(unittest.TestCase):
    def test_refused_before_packet_created(self):
        objdump = shutil.which("objdump")
        if objdump is None:
            self.skipTest("GNU objdump not installed")
        with tempfile.TemporaryDirectory() as td:
            artifact = Path(td) / "hl-node"
            artifact.write_bytes(b"stand-in; facts is patched below")
            packet = Path(td) / "packet"
            # facts() pins the real #115 binary by hash; patch it out so
            # this test exercises collect()'s validation ordering only.
            with mock.patch.object(evidence, "facts", return_value=([], {})):
                with self.assertRaises(ValueError):
                    evidence.collect(artifact, packet, Path(objdump))
            self.assertFalse(packet.exists())


if __name__ == "__main__":
    unittest.main()
