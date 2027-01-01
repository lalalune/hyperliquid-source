"""Drop-glue match.py --build must keep only the current spec's objects."""
import ast
import os
import shutil
import subprocess
import sys
import tempfile
import types
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKETS = [
    "research/work-items/RE-002-node115-map-pair-string-key-drop-glue/match.py",
    "research/work-items/RE-002-node115-opaque-field-result-drop-glue/match.py",
]


def load_build(rel):
    tree = ast.parse((ROOT / rel).read_text())
    fn = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "build")
    ns = {"os": os, "shutil": shutil, "subprocess": subprocess, "sys": sys, "Path": Path}
    exec(compile(ast.Module([fn], []), rel, "exec"), ns)
    return ns


class DropglueStaleObjectTests(unittest.TestCase):
    def test_previous_spec_object_not_kept(self):
        for rel in PACKETS:
            with self.subTest(packet=rel), tempfile.TemporaryDirectory() as tmp:
                tmp = Path(tmp)
                here, out = tmp / "packet", tmp / "out"
                (here / "harness/specs").mkdir(parents=True)
                (here / "harness/specs/spec_a.py").write_text("")
                deps = out / "target/release/deps"
                deps.mkdir(parents=True)
                stale = deps / "dg-old.dg.old-cgu.0.rcgu.o"
                stale.write_bytes(b"stale")  # mtime = now, inside any 1s window

                def fake_run(cmd, cwd=None, env=None, check=None):
                    if cmd[0] == "cargo":
                        (deps / "dg-new.dg.new-cgu.0.rcgu.o").write_bytes(b"fresh")
                    return types.SimpleNamespace(returncode=0)

                ns = load_build(rel)
                ns.update(HERE=here, OUT=out)
                ns["subprocess"] = types.SimpleNamespace(run=fake_run)
                ns["build"]()
                kept = sorted(p.name for p in sorted((out / "specs/spec_a/objects").glob("*.o")))
                self.assertEqual(kept, ["new-cgu.0.rcgu.o"])


if __name__ == "__main__":
    unittest.main()
