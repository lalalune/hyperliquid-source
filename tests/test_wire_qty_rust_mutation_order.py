"""Mutation-binding ordering test for the wire_qty_rust harness.

build() creates its output directory as must-be-new, but counted each
mutation binding exactly once only inside the mutant loop, after the
output directory was created and the first builds had run. A drifted
binding in the crate source therefore stranded a partial output, and
every retry failed because the output already existed, even after the
source was fixed. This test pins that every binding is counted exactly
once before the output directory is created: with no binding present
in the source, build() must fail without leaving output behind.

The harness imports heavy native-model modules at module level, so the
test extracts build() itself and runs it against stub namespaces; the
ordering under test is build()'s own.
"""
import ast
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
import types
import unittest

_TOOLS = Path(__file__).resolve().parents[1] / "tools"
_NAME = "wire_qty_rust"


def _require(ok, message):
    if not ok:
        raise ValueError(message)


def _load(root):
    tree = ast.parse((_TOOLS / (_NAME + ".py")).read_text(encoding="utf8"))
    node = next(n for n in tree.body
                if isinstance(n, ast.FunctionDef) and n.name == "build")
    stream = (json.dumps(dict(input_hex=b"a".hex(), expected={}),
                         sort_keys=True) + "\n").encode()
    native = types.SimpleNamespace(
        ROOT=root, SHA="0" * 64, OWNERS=[(0,)], PREFIX_SIZE=1,
        numeric_projection=lambda b, p, t: {})
    engine = types.SimpleNamespace(
        MASK=(1 << 64) - 1,
        Image=lambda data: types.SimpleNamespace(read=lambda a, n: b""))
    namespace = dict(
        Path=Path, hashlib=hashlib, json=json, os=os, shutil=shutil,
        subprocess=subprocess, sys=sys, __file__=str(root / "harness.py"),
        ROOT=root, BINARY="bin", SHA256="0" * 64,
        CRATE=root / "crate", COMPONENT=root / "component",
        PACKET=root, SOURCE=root / "component" / "lib.rs",
        FIXTURE=root / "component" / "target-vectors.tsv",
        DRIVER="",
        FROZEN_EXPECTED_SHA256=hashlib.sha256(stream).hexdigest(),
        require=_require, need=_require, native=native, engine=engine,
        native_record=lambda data: {"parameters": {}},
        corpus=lambda: [b"a"],
        measured_inputs=lambda: ({}, b"fn main() {}\n"),
        NativeStep=lambda data, strict=True: types.SimpleNamespace(),
        oracle=lambda binary: dict(fixture=b"x\n", inputs=b"",
                                   policy_inputs=b"", count=0,
                                   fixture_sha256="0" * 64),
        digest=lambda raw: hashlib.sha256(raw).hexdigest(),
        sha=lambda raw: hashlib.sha256(raw).hexdigest(),
    )
    if _NAME == "numeric_selector115_rust":
        namespace["native_record"] = lambda data: (0, {}, {})
    if _NAME == "wire_qty_rust":
        namespace["CRATE"] = "node115_quantity_preparation"
    exec(compile(ast.Module(body=[node], type_ignores=[]), _NAME, "exec"),
         namespace)
    return namespace["build"]


class MutationBindingOrderTests(unittest.TestCase):
    def test_drifted_binding_creates_no_output(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "bin").write_bytes(b"x")
            (root / "harness.py").write_text("# stub\n")
            # Crate source exists but contains none of the bindings.
            for folder in ("crate/src", "component"):
                (root / folder).mkdir(parents=True)
            (root / "crate/src/lib.rs").write_text("fn main() {}\n")
            (root / "component/lib.rs").write_text("fn main() {}\n")
            (root / "component/target-vectors.tsv").write_bytes(b"x\n")
            rustc = root / "rustc"
            rustc.write_text("#!/bin/sh\necho 'rustc 1.94.1 (fake)'\n")
            rustc.chmod(rustc.stat().st_mode | stat.S_IEXEC)
            func = _load(root)
            out = root / "out"
            with self.assertRaises(
                    (ValueError, FileNotFoundError,
                     subprocess.CalledProcessError)):
                func(str(root / 'bin'), str(rustc), out, controls=True)
            self.assertFalse(out.exists(),
                             "drifted binding stranded partial output")


if __name__ == "__main__":
    unittest.main()
