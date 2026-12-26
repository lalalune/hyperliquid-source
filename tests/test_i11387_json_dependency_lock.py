import importlib.util
import json
from pathlib import Path
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-i11387-json-dependency-lock"
spec = importlib.util.spec_from_file_location("i11387_json_lock", PACKET / "verify.py")
verify = importlib.util.module_from_spec(spec)
spec.loader.exec_module(verify)


class JsonDependencyLock(unittest.TestCase):
    def test_pins_and_linked_body_non_regression(self):
        doc = json.loads((PACKET / "records.json").read_text())
        totals = verify.verify(doc)
        self.assertEqual(set(totals), {"library/", "native/"})

    def test_memchr_versions_are_not_interchangeable(self):
        for lock in verify.LOCKS:
            packages = verify.lock_packages(ROOT / lock)
            memchr, = (row for row in packages if row["name"] == "memchr")
            memchr["version"] = "2.8.2" if lock == "src/hl-node/Cargo.lock" else "2.7.4"
            with self.subTest(lock=lock), patch.object(verify, "lock_packages", return_value=packages):
                with self.assertRaisesRegex(ValueError, "memchr version"):
                    verify.verify_lock(ROOT, lock)

    def test_old_path_in_a_comment_does_not_validate_a_patch(self):
        manifest = ROOT / "src/hl-node/Cargo.toml"
        text = manifest.read_text()
        wrong = text.replace("vendor/memchr-2.7.4", "../global-constants/vendor/memchr-2.8.2")
        original_read = Path.read_text

        def read(path):
            return wrong + "\n# vendor/memchr-2.7.4" if path == manifest else original_read(path)

        with patch.object(Path, "read_text", read), self.assertRaisesRegex(ValueError, "memchr patch path"):
            verify.verify_lock(ROOT, "src/hl-node/Cargo.lock")

    def test_corruption_controls(self):
        self.assertEqual(verify.self_test(), 5)


if __name__ == "__main__":
    unittest.main()
