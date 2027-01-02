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
        (self.root / "tools" / "verifier.py").write_text("VERIFIER\n", encoding='utf-8')
        packet = self.root / "research" / "packet"
        packet.mkdir(parents=True)
        (packet / "records.json").write_text("{}", encoding='utf-8')
        image = self.root / "artifacts" / "node" / "115"
        image.mkdir(parents=True)
        (image / "hl-node").write_text("node", encoding='utf-8')

    def test_normal_copy_still_isolates(self):
        base = subject.packet_copy(
            self.root, "research/packet", "tools/verifier.py", "ok-1")
        self.addCleanup(shutil.rmtree, base, True)
        self.assertEqual(
            (base / "tools" / "verifier.py").read_text(encoding='utf-8'), "VERIFIER\n")
        self.assertTrue((base / "research" / "packet" / "records.json").exists())
        self.assertTrue((base / "artifacts" / "node" / "115" / "hl-node").exists())

    def test_top_level_and_deep_verifier_paths_copy(self):
        # _relative_path accepts a top-level verifier (its parent
        # is the fresh base) and a deeply nested one; the bare
        # parent.mkdir() crashed on both spellings.
        (self.root / "verifier.py").write_text("TOP\n", encoding='utf-8')
        deep = self.root / "a" / "b"
        deep.mkdir(parents=True)
        (deep / "verifier.py").write_text("DEEP\n", encoding='utf-8')
        base = subject.packet_copy(
            self.root, "research/packet", "verifier.py", "top")
        self.addCleanup(shutil.rmtree, base, True)
        self.assertEqual((base / "verifier.py").read_text(encoding='utf-8'), "TOP\n")
        base = subject.packet_copy(
            self.root, "research/packet", "a/b/verifier.py", "deep")
        self.addCleanup(shutil.rmtree, base, True)
        self.assertEqual(
            (base / "a" / "b" / "verifier.py").read_text(encoding='utf-8'), "DEEP\n")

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


class RelativeRootPacketCopyTests(PacketCopyTests):
    def test_relative_root_sibling_overlay_resolves(self):
        # With a relative root, the sibling-overlay symlink
        # target was the relative sibling path, which resolves
        # relative to the symlink inside the isolated base --
        # dangling, so the overlay records were invisible.
        import os
        sibling = self.root / "research" / "other"
        sibling.mkdir(parents=True)
        (sibling / "records.json").write_text('{"sibling": 1}', encoding='utf-8')
        cwd = os.getcwd()
        os.chdir(self.root.parent)
        try:
            base = subject.packet_copy(
                self.root.name, "research/packet",
                "tools/verifier.py", "relroot")
        finally:
            os.chdir(cwd)
        self.addCleanup(shutil.rmtree, base, True)
        overlay = base / "research" / "other" / "records.json"
        self.assertTrue(overlay.exists())
        self.assertEqual(overlay.read_text(encoding='utf-8'), '{"sibling": 1}')


if __name__ == "__main__":
    unittest.main()
