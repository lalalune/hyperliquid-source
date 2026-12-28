from pathlib import Path
import sys
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import node115_thinlto as subject


class BuildObjectsFlagsTests(unittest.TestCase):
    def test_rejects_non_exact_flags(self):
        class StrSubclass(str):
            pass

        for bad in (
            ("--crate-name", "x"),
            "--crate-name x",
            ["--crate-name", "x", 123],
            ["--crate-name", "x", True],
            ["--crate-name", StrSubclass("x")],
            None,
        ):
            with self.subTest(bad=bad), mock.patch.object(
                subject.subprocess, "run"
            ) as run, self.assertRaisesRegex(ValueError, "exact list of exact str"):
                subject.build_objects("src.rs", bad)
            run.assert_not_called()

    def test_crate_name_requires_value(self):
        for bad in ([], ["--crate-name"], ["--crate-name", ""]):
            with self.subTest(bad=bad), mock.patch.object(
                subject.subprocess, "run"
            ) as run, self.assertRaises(ValueError):
                subject.build_objects("src.rs", bad)
            run.assert_not_called()

    def test_valid_flags_build(self):
        def fake_run(args, cwd, check):
            self.assertEqual(
                args,
                [*subject.RUSTC, "--crate-name", "x", "--target",
                 subject.TARGET, "src.rs", "-o", "x"],
            )
            (Path(cwd) / "x.x.abc.rcgu.o").write_bytes(b"obj")

        with mock.patch.object(subject.subprocess, "run", fake_run):
            # Older recipes carry the rustup selector; it is stripped.
            self.assertEqual(
                subject.build_objects("src.rs", ["+1.95.0", "--crate-name", "x"]),
                [b"obj"],
            )

    def test_crate_name_must_be_plain_identifier_once(self):
        for bad in (
            ["--crate-name", "../escape"],
            ["--crate-name", "a/b"],
            ["--crate-name", ".."],
            ["--crate-name", "*"],
            ["--crate-name", "-o"],
            ["--crate-name", "good", "--crate-name", "../escape"],
        ):
            with self.subTest(bad=bad), mock.patch.object(
                subject.subprocess, "run"
            ) as run, self.assertRaisesRegex(ValueError, "plain crate identifier"):
                subject.build_objects("src.rs", bad)
            run.assert_not_called()

    def test_hyphenated_crate_name_builds(self):
        def fake_run(args, cwd, check):
            (Path(cwd) / "my-crate.my-crate.abc.rcgu.o").write_bytes(b"obj")

        with mock.patch.object(subject.subprocess, "run", fake_run):
            self.assertEqual(
                subject.build_objects("src.rs", ["--crate-name", "my-crate"]),
                [b"obj"],
            )


if __name__ == "__main__":
    unittest.main()
