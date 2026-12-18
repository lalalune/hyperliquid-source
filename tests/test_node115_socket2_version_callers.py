import importlib.util
from pathlib import Path
import unittest

PACKET = Path(__file__).resolve().parents[1] / "research/work-items/RE-002-node115-socket2-version-callers/names.py"


class Socket2VersionCallers(unittest.TestCase):
    def setUp(self):
        spec = importlib.util.spec_from_file_location("socket2_version_callers", PACKET)
        self.packet = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.packet)

    def test_records_and_labels_follow_from_the_binary(self):
        self.packet.verify()

    def test_path_pattern_reads_crate_and_release(self):
        m = self.packet.PATH.match(b"/home/ubuntu/hl/code_Mainnet/z_vendor/socket2-0.4.10/src/socket.rs")
        self.assertEqual(m.group(1), b"socket2-0.4.10")
        self.assertIsNone(self.packet.PATH.match(b"z_vendor/tokio-1.0/src/net.rs"))


if __name__ == "__main__":
    unittest.main()
