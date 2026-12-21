import shutil
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import node115_lu_test_copy as subject


class PacketCopyTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix="lu-test-copy-root-"))
        self.addCleanup(shutil.rmtree, self.root, True)
        (self.root / "tools").mkdir()
        (self.root / "tools" / "verifier.py").write_text("VERIFIER\n")
        packet = self.root / "research" / "packet"
        packet.mkdir(parents=True)
        (packet / "records.json").write_text("{}")
        image = self.root / "artifacts" / "node" / "115"
        image.mkdir(parents=True)
        (image / "hl-node").write_text("node")

    def test_normal_copy_still_isolates(self):
        base = subject.packet_copy(
            self.root, "research/packet", "tools/verifier.py", "ok-1")
        self.addCleanup(shutil.rmtree, base, True)
        self.assertEqual(
            (base / "tools" / "verifier.py").read_text(), "VERIFIER\n")
        self.assertTrue((base / "research" / "packet" / "records.json").exists())
        self.assertTrue((base / "artifacts" / "node" / "115" / "hl-node").exists())

    def test_nested_and_top_level_verifier_copy(self):
        # Valid relative verifier_rel spellings must copy, not crash
        # raw: nested needs intermediate parents created, top-level
        # has base itself as the (already existing) parent.
        (self.root / "tools" / "sub").mkdir()
        (self.root / "tools" / "sub" / "verifier.py").write_text("NESTED\n")
        (self.root / "verifier.py").write_text("TOP\n")
        for rel, text in (("tools/sub/verifier.py", "NESTED\n"),
                          ("verifier.py", "TOP\n")):
            with self.subTest(rel=rel):
                base = subject.packet_copy(
                    self.root, "research/packet", rel, "nested")
                self.addCleanup(shutil.rmtree, base, True)
                self.assertEqual((base / rel).read_text(), text)
                self.assertTrue(
                    (base / "research" / "packet" / "records.json").exists())
                self.assertTrue(
                    (base / "artifacts" / "node" / "115" / "hl-node").exists())

    def test_escaping_and_non_exact_spellings_reject(self):
        # Absolute / ".." rel paths discard or walk out of the
        # isolated base in ``base / rel``; they must refuse
        # before any mkdir/copy side effect, as must non-exact
        # path/tag spellings.
        class StrSubclass(str):
            pass

        class LyingMeta(type):
            def __eq__(cls, other):
                return True

        class EvilStr(str, metaclass=LyingMeta):
            pass

        cases = [
            (self.root, str(self.root / "research" / "packet"),
             "tools/verifier.py", "abs"),
            (self.root, "../packet", "tools/verifier.py", "dotdot"),
            (self.root, "research/packet", "/tmp/verifier.py", "absv"),
            (self.root, "research/packet", "tools/../../verifier.py", "ddv"),
            (self.root, StrSubclass("research/packet"),
             "tools/verifier.py", "sub"),
            (self.root, EvilStr("research/packet"),
             "tools/verifier.py", "evilrel"),
            (EvilStr(str(self.root)), "research/packet",
             "tools/verifier.py", "evilroot"),
            (self.root, "research/packet", "tools/verifier.py", "a/b"),
            (self.root, "research/packet", "tools/verifier.py", ".."),
            (self.root, "research/packet", "tools/verifier.py", None),
            (None, "research/packet", "tools/verifier.py", "root"),
            (self.root, b"research/packet", "tools/verifier.py", "bytes"),
        ]
        for args in cases:
            with self.subTest(args=args):
                with self.assertRaises(ValueError):
                    subject.packet_copy(*args)


if __name__ == "__main__":
    unittest.main()
