"""A failed git ls-files in a checkout must not skip the unlisted check."""
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import verify_packets


class UnlistedFilesGitFailureTests(unittest.TestCase):
    def test_failed_ls_files_in_a_checkout_is_an_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve() / "repo"
            (root / "research/work-items").mkdir(parents=True)
            # An empty .git makes this a checkout git itself refuses to
            # read, so ls-files exits non-zero exactly as it does for a
            # dubious-ownership refusal or a corrupt index.
            (root / ".git").mkdir()
            with self.assertRaisesRegex(ValueError, "git ls-files failed"):
                verify_packets.unlisted_files(root, set(), set())

    def test_no_checkout_still_skips_the_check(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve() / "repo"
            (root / "research/work-items").mkdir(parents=True)
            self.assertIsNone(verify_packets.unlisted_files(root, set(), set()))


if __name__ == "__main__":
    unittest.main()
