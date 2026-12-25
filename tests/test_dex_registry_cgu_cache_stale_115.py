"""A persistent --cache-dir must not feed stale save-temps objects to a rebuild.

compile_harness collects *.rcgu.o by globbing its build directory.
rustc/cargo name those objects by a hash that changes with the source
and never delete the previous set, so keying the directory by packet
name alone returned the old objects beside the new ones after a harness
source edit, and windows were matched against code that no longer
exists. The build directory is content-addressed instead.
"""
import hashlib
import importlib.util
import subprocess
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
PACKET = ROOT / "research/work-items/RE-007-node115-dex-registry-cgu-unwind-identity"
PKT = "RE-007-node115-dex-registry-perp-fold"


def load_verify():
    spec = importlib.util.spec_from_file_location("dex_cgu_verify", PACKET / "verify.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class CacheStaleTest(unittest.TestCase):
    def test_changed_source_does_not_return_stale_rcgu(self):
        verify = load_verify()
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            # A stand-in harness packet whose main.rs we can edit.
            wi = tmp / "work-items"
            pdir = wi / PKT
            pdir.mkdir(parents=True)
            (pdir / "ext.rs").write_text("pub fn ext() {}\n")
            (pdir / "main.rs").write_text("fn main() { let _ = 1; }\n")
            cache = tmp / "cache"
            cache.mkdir()

            def fake_run(cmd, **kwargs):
                # rustc -o <tdir>/main with save-temps: one rcgu object
                # named by a source hash, as the real compiler names it.
                if "-o" in cmd:
                    out = Path(cmd[cmd.index("-o") + 1])
                    if out.name == "main":
                        digest = hashlib.sha256(
                            (pdir / "main.rs").read_bytes()).hexdigest()[:8]
                        (out.parent / f"main.{digest}.rcgu.o").write_bytes(b"obj")
                return subprocess.CompletedProcess(cmd, 0)

            with mock.patch.object(verify, "WI", wi), \
                    mock.patch.object(verify, "ROOT", tmp), \
                    mock.patch.object(verify.subprocess, "run", fake_run):
                first = verify.compile_harness("rustc", PKT, None, cache)
                self.assertEqual(len(first), 1)
                # Edit the harness source and rebuild into the same cache.
                (pdir / "main.rs").write_text("fn main() { let _ = 2; }\n")
                second = verify.compile_harness("rustc", PKT, None, cache)
            self.assertEqual(len(second), 1,
                             f"stale rcgu returned beside fresh: {second}")
            self.assertNotEqual(second[0].name, first[0].name)
            # Identical inputs still reuse the same build directory.
            with mock.patch.object(verify, "WI", wi), \
                    mock.patch.object(verify, "ROOT", tmp), \
                    mock.patch.object(verify.subprocess, "run", fake_run):
                third = verify.compile_harness("rustc", PKT, None, cache)
            self.assertEqual([p.name for p in third], [p.name for p in second])
            self.assertEqual(third[0].parent, second[0].parent)


if __name__ == "__main__":
    unittest.main()
