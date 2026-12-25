"""Output-ordering tests for the gossip Rust composition harnesses.

Both harnesses create the output directory with exist_ok=False. Creating
it before validating the binary, frozen cases and compiler strands a
partial output on any early failure, and every retry then fails with
FileExistsError even after the input is fixed. These tests pin that an
early failure leaves no output directory behind.
"""
import importlib.util
from pathlib import Path
import sys
import tempfile
import types
import unittest

_TOOLS = Path(__file__).resolve().parents[1] / "tools"


def _load(name):
    oracle_name = name.replace("_rust", "")
    saved = sys.modules.get(oracle_name)
    stub = types.ModuleType(oracle_name)
    stub.validate = lambda path: {}
    sys.modules[oracle_name] = stub
    try:
        spec = importlib.util.spec_from_file_location(name, _TOOLS / (name + ".py"))
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module
    finally:
        if saved is None:
            del sys.modules[oracle_name]
        else:
            sys.modules[oracle_name] = saved


class OutputOrderTests(unittest.TestCase):
    def _run_expecting_no_output(self, name, rustc, binary_name):
        harness = _load(name)
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "cases.tsv").write_text("a\tb\tc\td\te\n")
            (root / "bin").write_bytes(b"x")
            harness.C = root
            out = root / "out"
            argv = sys.argv
            sys.argv = [name, "--rustc", rustc, "--output", str(out),
                        "--binary", str(root / binary_name)]
            try:
                with self.assertRaises((FileNotFoundError, RuntimeError)):
                    harness.main()
            finally:
                sys.argv = argv
            self.assertFalse(out.exists())

    def test_missing_rustc_creates_no_output(self):
        for name in ("gossip_rpc_request_rust", "gossip_response_record_rust"):
            with self.subTest(name=name):
                self._run_expecting_no_output(name, "/nonexistent-rustc", "bin")

    def test_missing_binary_creates_no_output(self):
        for name in ("gossip_rpc_request_rust", "gossip_response_record_rust"):
            with self.subTest(name=name):
                self._run_expecting_no_output(name, sys.executable, "no-such-bin")


if __name__ == "__main__":
    unittest.main()
