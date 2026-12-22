"""Mutation-binding ordering tests for three node115 Rust build harnesses.

Each build() creates its output directory (which must be new on every
retry) and runs the full o0/o3 compile plus smoke test before reading
the crate source and checking that every mutation binding still occurs
exactly once. A drifted binding therefore stranded a partial output,
and every retry failed with 'output must be new' even after the source
was fixed. These tests pin that the source read and binding checks
happen before the output directory is created: with a binding missing,
build() must fail without leaving output behind.

The harnesses import heavy native-model modules at module level, so the
tests extract build() itself and run it against stub namespaces; the
ordering under test is build()'s own.
"""
import ast
import hashlib
import json
from pathlib import Path
import stat
import subprocess
import tempfile
import unittest

_TOOLS = Path(__file__).resolve().parents[1] / "tools"
_NAMES = (
    "node115_latency_pair_rust",
    "node115_snapshot_selectors_rust",
    "node115_weighted_fold_rust",
)
_INPUTS = b"a\n"
_EXPECTED = b"b\n"


def _need(ok, message):
    if type(ok) is not bool or type(message) is not str:
        raise ValueError("need requires exact bool condition and str message")
    if not ok:
        raise ValueError(message)


def _sha(raw):
    return hashlib.sha256(raw).hexdigest()


def _load_build(name, root):
    tree = ast.parse((_TOOLS / (name + ".py")).read_text(encoding="utf8"))
    node = next(n for n in tree.body
                if isinstance(n, ast.FunctionDef) and n.name == "build")
    packet = root / "packet"
    component = root / "component"
    packet.mkdir()
    component.mkdir()
    (packet / "FREEZE.json").write_text(json.dumps(
        {"input_sha256": _sha(_INPUTS), "expected_sha256": _sha(_EXPECTED)}))
    for fname in ("native-records.json", "native-controls.json",
                  "selected-instructions.json", "conversion-bindings.json"):
        (packet / fname).write_text("{}")
    (packet / "target-smoke.tsv").write_bytes(b"smoke\n")
    (component / "target-smoke.tsv").write_bytes(b"smoke\n")
    # Crate source exists but contains none of the mutation bindings.
    (component / "lib.rs").write_text("fn main() {}\n")
    result = {"inputs": _INPUTS, "expected": _EXPECTED, "record": {},
              "controls": {}, "selected_instructions": {},
              "conversions": {}, "count": 1}
    namespace = dict(
        Path=Path, hashlib=hashlib, json=json, subprocess=subprocess,
        PACKET=packet, COMPONENT=component, need=_need, sha=_sha,
        oracle=lambda binary: result,
    )
    exec(compile(ast.Module(body=[node], type_ignores=[]), name, "exec"),
         namespace)
    return namespace["build"]


class MutationBindingOrderTests(unittest.TestCase):
    def test_drifted_binding_creates_no_output(self):
        for name in _NAMES:
            with self.subTest(name=name), tempfile.TemporaryDirectory() as td:
                root = Path(td)
                rustc = root / "rustc"
                rustc.write_text("#!/bin/sh\necho 'rustc 1.94.1 (fake)'\n")
                rustc.chmod(rustc.stat().st_mode | stat.S_IEXEC)
                build = _load_build(name, root)
                out = root / "out"
                with self.assertRaises((ValueError, FileNotFoundError)):
                    build(root / "bin", rustc, out)
                self.assertFalse(out.exists(),
                                 "drifted binding stranded partial output")


if __name__ == "__main__":
    unittest.main()
