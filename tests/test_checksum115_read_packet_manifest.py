"""read_packet must verify every MANIFEST.sha256 entry, not only the
four packet files: the committed manifest also lists README.md."""
import hashlib
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import checksum115 as tool  # noqa: E402


class ReadPacketManifestTests(unittest.TestCase):
    def copy_packet(self, td):
        dest = Path(td) / "packet"
        shutil.copytree(tool.PACKET, dest)
        return dest

    def test_committed_packet_still_reads(self):
        result, _records = tool.read_packet()
        self.assertEqual(result["cases"]["count"], 2400)

    def test_tampered_readme_is_refused(self):
        with tempfile.TemporaryDirectory() as td:
            dest = self.copy_packet(td)
            (dest / "README.md").write_text("tampered\n")
            with self.assertRaisesRegex(ValueError, "README.md"):
                tool.read_packet(dest)

    def test_extra_and_escaping_entries_are_refused(self):
        with tempfile.TemporaryDirectory() as td:
            dest = self.copy_packet(td)
            manifest = dest / "MANIFEST.sha256"
            digest = hashlib.sha256(b"x").hexdigest()
            manifest.write_text(manifest.read_text() + f"{digest}  evil.txt\n")
            with self.assertRaisesRegex(ValueError, "evil.txt"):
                tool.read_packet(dest)
        with tempfile.TemporaryDirectory() as td:
            dest = self.copy_packet(td)
            manifest = dest / "MANIFEST.sha256"
            digest = hashlib.sha256(b"x").hexdigest()
            manifest.write_text(manifest.read_text() + f"{digest}  ../evil.txt\n")
            with self.assertRaisesRegex(ValueError, "escapes"):
                tool.read_packet(dest)


if __name__ == "__main__":
    unittest.main()
