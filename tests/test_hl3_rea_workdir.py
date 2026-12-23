"""The REA.md inspect example must work in a fresh clone.

``work/`` is gitignored and absent from a fresh checkout, so a shell
redirection into it fails before the command runs unless the snippet
creates the directory first (as tools/rea_smoke.py does internally).
"""
import pathlib
import re
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]


def snippet():
    text = (ROOT / "docs/REA.md").read_text(encoding="utf-8")
    for block in re.findall(r"```sh\n(.*?)```", text, re.S):
        if "rea-node115-rust.json" in block:
            return block
    raise AssertionError("inspect-rust-binary example not found in docs/REA.md")


class ReaWorkdirTest(unittest.TestCase):
    def test_snippet_creates_workdir_before_redirect(self):
        lines = [ln.strip() for ln in snippet().splitlines() if ln.strip()]
        redirect = next(i for i, ln in enumerate(lines)
                        if "work/rea-node115-rust.json" in ln)
        self.assertTrue(
            any(ln == "mkdir -p work" for ln in lines[:redirect]),
            "snippet redirects into gitignored work/ without creating it",
        )

    def test_snippet_runs_in_fresh_tree(self):
        # Run the documented snippet verbatim except for stubbing the REA
        # invocation itself (no pinned Node package in this test env);
        # the mkdir/redirect logic under test is unchanged.
        script = re.sub(
            r"python3 tools/rea\.py inspect-rust-binary \S+ --format json",
            "printf '{}'",
            snippet(),
        )
        with tempfile.TemporaryDirectory() as tmp:
            proc = subprocess.run(["sh", "-c", script], cwd=tmp,
                                  capture_output=True, text=True)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            out = pathlib.Path(tmp) / "work/rea-node115-rust.json"
            self.assertEqual(out.read_text(encoding="utf-8"), "{}")


if __name__ == "__main__":
    unittest.main()
