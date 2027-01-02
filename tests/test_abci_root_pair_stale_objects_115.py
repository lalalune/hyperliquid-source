"""abci root-pair build() must ignore a previous probe's objects in a reused --out dir."""
import ast
import os
import subprocess
import tempfile
import types
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = "research/work-items/RE-009-i3923-abci-root-pair"
END_START = 0x41c7b27 - 0x41c7780


def load_build(name):
    tree = ast.parse((ROOT / PACKET / name).read_text(encoding='utf-8'))
    fn = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "build")
    ns = {"subprocess": types.SimpleNamespace(run=lambda *a, **k: None),
          "CMD": "cargo build", "END": END_START, "START": 0,
          "require": lambda cond, msg: (_ for _ in ()).throw(AssertionError(msg)) if not cond else None}
    exec(compile(ast.Module([fn], []), name, "exec"), ns)
    return ns


class RootPairStaleObjectTests(unittest.TestCase):
    def _run(self, name, fn_name):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            (out / "app/src").mkdir(parents=True)
            deps = out / "target/release/deps"
            deps.mkdir(parents=True)
            stale = deps / "app-stale.rcgu.o"
            stale.write_bytes(b"stale-object")
            old = stale.stat().st_mtime_ns - 10**12
            os.utime(stale, ns=(old, old))
            fresh = deps / "app-fresh.rcgu.o"
            fresh.write_bytes(b"fresh-object")
            future = fresh.stat().st_mtime_ns + 10**12
            os.utime(fresh, ns=(future, future))

            def functions(paths, *a, **k):
                return [types.SimpleNamespace(
                    name=fn_name, body=b"x" * END_START,
                    obj=types.SimpleNamespace(data=p.read_bytes())) for p in paths]

            ns = load_build(name)
            ns["h"] = types.SimpleNamespace(functions=functions)
            result = ns["build"](out, b"source")
            fn = result[0] if isinstance(result, tuple) else result
            self.assertEqual(fn.obj.data, b"fresh-object")

    def test_pair_ignores_stale_object(self):
        self._run("pair.py", "try_for_each4call28")

    def test_buffered_ignores_stale_object(self):
        self._run("buffered.py", "x$RF$T$GT$9serialize")


if __name__ == "__main__":
    unittest.main()
