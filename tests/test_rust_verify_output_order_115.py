"""Output-ordering tests for five node115 Rust verify harnesses.

Each verify() creates its output directory with exist_ok=False, but read
the crate source (or measured inputs) only after creating it. A missing
source therefore stranded a partial output, and every retry failed with
FileExistsError even after the source was restored. These tests pin that
the source read happens before the output directory is created: with the
crate source missing, verify() must fail without leaving output behind.

The harnesses import heavy native-model modules at module level, so the
tests extract verify() itself and run it against stub namespaces; the
ordering under test is verify()'s own.
"""
import ast
import hashlib
import json
from pathlib import Path
import stat
import subprocess
import tempfile
import types
import unittest

_TOOLS = Path(__file__).resolve().parents[1] / "tools"
_NAMES = (
    "newline_requests115_rust",
    "nonce_ring_rust",
    "numeric_selector115_rust",
    "packed_word_step115_rust",
    "priority_three115_rust",
)


def _require(ok, message):
    if not ok:
        raise ValueError(message)


def _load_verify(name, root):
    tree = ast.parse((_TOOLS / (name + ".py")).read_text(encoding="utf8"))
    node = next(n for n in tree.body
                if isinstance(n, ast.FunctionDef) and n.name == "verify")
    stream = (json.dumps(dict(input_hex=b"a".hex(), expected={}),
                         sort_keys=True) + "\n").encode()
    native = types.SimpleNamespace(
        ROOT=root, SHA="0" * 64, OWNERS=[(0,)], PREFIX_SIZE=1,
        numeric_projection=lambda b, p, t: {})
    engine = types.SimpleNamespace(
        Image=lambda data: types.SimpleNamespace(read=lambda a, n: b""))
    namespace = dict(
        Path=Path, hashlib=hashlib, json=json, subprocess=subprocess,
        ROOT=root, BINARY="bin", SHA256="0" * 64,
        CRATE=root / "missing-crate", PACKET=root,
        FROZEN_EXPECTED_SHA256=hashlib.sha256(stream).hexdigest(),
        require=_require, native=native, engine=engine,
        native_record=lambda data: {"parameters": {}},
        corpus=lambda: [b"a"],
        measured_inputs=lambda: (_ for _ in ()).throw(
            FileNotFoundError("missing measured input")),
    )
    # numeric_selector115_rust unpacks native_record into three values.
    if name == "numeric_selector115_rust":
        namespace["native_record"] = lambda data: (0, {}, {})
    exec(compile(ast.Module(body=[node], type_ignores=[]), name, "exec"),
         namespace)
    return namespace["verify"]


class VerifyOutputOrderTests(unittest.TestCase):
    def test_missing_source_creates_no_output(self):
        for name in _NAMES:
            with self.subTest(name=name), tempfile.TemporaryDirectory() as td:
                root = Path(td)
                (root / "bin").write_bytes(b"x")
                rustc = root / "rustc"
                rustc.write_text("#!/bin/sh\necho 'rustc 1.94.1 (fake)'\n")
                rustc.chmod(rustc.stat().st_mode | stat.S_IEXEC)
                verify = _load_verify(name, root)
                out = root / "out"
                with self.assertRaises(FileNotFoundError):
                    verify(str(rustc), str(out))
                self.assertFalse(out.exists())


if __name__ == "__main__":
    unittest.main()
