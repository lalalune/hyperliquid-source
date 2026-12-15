"""Tests for the isolated LU packet copy helper.

packet_copy joins packet_rel and verifier_rel onto both the source
root and a fresh isolated base. An absolute or ".." spelling would
make Path discard or escape that base, so the tamper copy would
read and write outside the isolation it exists to provide; such
spellings must be refused before anything is copied.
"""
import os
from pathlib import Path
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from node115_lu_test_copy import packet_copy  # noqa: E402

PACKET_REL = os.path.join("research", "work-items", "pkt")
VERIFIER_REL = os.path.join("tools", "verifier.py")


class PacketCopyTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="lu-test-copy-"))
        self.root = self.tmp / "root"
        packet = self.root / PACKET_REL
        packet.mkdir(parents=True)
        (packet / "records.json").write_text("{}\n")
        sibling = self.root / "research" / "work-items" / "other"
        sibling.mkdir(parents=True)
        (sibling / "records.json").write_text("{}\n")
        (self.root / "tools").mkdir()
        (self.root / VERIFIER_REL).write_text("# verifier\n")
        image = self.root / "artifacts" / "node" / "115" / "hl-node"
        image.parent.mkdir(parents=True)
        image.write_bytes(b"node")
        self.bases = []

    def tearDown(self):
        for base in self.bases:
            shutil.rmtree(base, ignore_errors=True)
        shutil.rmtree(self.tmp, ignore_errors=True)

    def copy(self, packet_rel=PACKET_REL, verifier_rel=VERIFIER_REL,
             tag="pkt"):
        base = packet_copy(self.root, packet_rel, verifier_rel, tag)
        self.bases.append(base)
        return base

    def test_isolated_copy_layout(self):
        base = self.copy()
        self.assertEqual((base / VERIFIER_REL).read_text(), "# verifier\n")
        copied = base / PACKET_REL / "records.json"
        self.assertEqual(copied.read_text(), "{}\n")
        self.assertFalse(copied.is_symlink())
        overlay = base / "research" / "work-items" / "other"
        self.assertTrue(overlay.is_symlink())
        image = base / "artifacts" / "node" / "115" / "hl-node"
        self.assertTrue(image.is_symlink())
        self.assertEqual(image.read_bytes(), b"node")
        # Mutating the copy leaves the source packet untouched.
        copied.write_text('{"tampered": true}\n')
        self.assertEqual(
            (self.root / PACKET_REL / "records.json").read_text(), "{}\n")

    def test_nested_verifier_path(self):
        nested = self.root / "tools" / "sub" / "verifier.py"
        nested.parent.mkdir()
        nested.write_text("# nested\n")
        base = self.copy(verifier_rel=os.path.join("tools", "sub",
                                                   "verifier.py"))
        self.assertEqual(
            (base / "tools" / "sub" / "verifier.py").read_text(),
            "# nested\n")

    def test_escaping_paths_refused(self):
        outside = self.tmp / "outside"
        bad_packets = (str(outside / "pkt"),
                       os.path.join("..", "outside", "pkt"),
                       os.path.join("research", "..", "..", "outside"),
                       "", ".", None, 123, True)
        for bad in bad_packets:
            with self.assertRaises(ValueError, msg=repr(bad)):
                packet_copy(self.root, bad, VERIFIER_REL, "pkt")
        bad_verifiers = (str(outside / "verifier.py"),
                         os.path.join("..", "verifier.py"),
                         "", None, 123, False)
        for bad in bad_verifiers:
            with self.assertRaises(ValueError, msg=repr(bad)):
                packet_copy(self.root, PACKET_REL, bad, "pkt")
        # Nothing was copied to the escape target.
        self.assertFalse(outside.exists())

    def test_escaping_tags_refused(self):
        for bad in ("", "a/b", "..", "../x", "a b", None, 123, True):
            with self.assertRaises(ValueError, msg=repr(bad)):
                packet_copy(self.root, PACKET_REL, VERIFIER_REL, bad)


if __name__ == "__main__":
    unittest.main()
