"""serde-json templates.py compile_crate must capture this invocation's unit, not the newest .d."""
import ast
import json
import os
import shutil
import subprocess
import tempfile
import types
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REL = "research/work-items/RE-002-node115-serde-json-release-sites/templates.py"
TRIPLE = "x86_64-unknown-linux-gnu"


def load_compile_crate(harness):
    tree = ast.parse((ROOT / REL).read_text(encoding='utf-8'))
    fn = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "compile_crate")
    ns = {"os": os, "shutil": shutil, "subprocess": subprocess, "json": json,
          "H": harness, "TRIPLE": TRIPLE}
    exec(compile(ast.Module([fn], []), REL, "exec"), ns)
    return ns


class TemplatesStemTests(unittest.TestCase):
    def test_stale_future_mtime_unit_not_captured(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            harness = tmp / "harness"
            (harness / "bin_sjb").mkdir(parents=True)
            (harness / "bin_sjb/Cargo.toml").write_text('serde_json = "1.0.154"\n', encoding='utf-8')
            root = tmp / "root"
            deps = root / "target" / TRIPLE / "release/deps"
            deps.mkdir(parents=True)
            stale = deps / "hl_node115_sjb_bin-stale.d"
            stale.write_text("stale", encoding='utf-8')
            future = stale.stat().st_mtime_ns + 10**15
            os.utime(stale, ns=(future, future))
            (deps / "hl_node115_sjb_bin-stale.serde_json.rcgu.o").write_bytes(b"stale-obj")

            def fake_check_output(cmd, cwd=None, env=None):
                (deps / "hl_node115_sjb_bin-fresh.d").write_text("fresh", encoding='utf-8')
                (deps / "hl_node115_sjb_bin-fresh.serde_json.rcgu.o").write_bytes(b"fresh-obj")
                return json.dumps({"reason": "compiler-artifact", "fresh": False,
                                   "target": {"name": "hl_node115_sjb_bin"}}).encode()

            ns = load_compile_crate(harness)
            ns["subprocess"] = types.SimpleNamespace(
                run=lambda *a, **k: types.SimpleNamespace(returncode=0),
                check_output=fake_check_output)
            ns["compile_crate"](root, "1.0.155")
            kept = sorted(p.name for p in (root / "v155/objects").glob("*.o"))
            self.assertEqual(kept, ["hl_node115_sjb_bin-fresh.serde_json.rcgu.o"])


if __name__ == "__main__":
    unittest.main()
