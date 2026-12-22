"""Authentic scalar expectations and fail-closed build admission; no target execution."""
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tools'))
import wire_qty_rust as subject


class WireQtyRustTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.expected = subject.oracle()

    def test_frozen_expectations_regenerate_from_authenticated_operands(self):
        expected = self.expected
        self.assertEqual(subject.FIXTURE.read_bytes(), expected['fixture'])
        freeze = json.loads((subject.PACKET/'PRE-RUST-FREEZE.json').read_text())
        self.assertEqual(freeze['fixture_sha256'], expected['fixture_sha256'])
        self.assertFalse(freeze['source_exists'])
        self.assertEqual((freeze['cases'], expected['count']), (2540, 2540))

    def test_all_exit_scales_zero_cap_and_limb_carries_have_witnesses(self):
        rows = [tuple(map(int, line.split())) for line in self.expected['fixture'].splitlines()]
        self.assertEqual({r[2] for r in rows}, set(range(9)))
        selected = {r[0]: r for r in rows}
        self.assertEqual(selected[0], (0, 0, 0, 0, 0, 0, 0))
        self.assertEqual(selected[10**9][1:3], (10, 0))
        for n in [(1 << 32)-1, 1 << 32, (1 << 32)+1, (1 << 63)-1]:
            r = selected[n]
            self.assertEqual((r[6] << 32) | r[5], r[1])
            self.assertEqual(r[1]*10**(8-r[2]), n)

    def test_actual_operand_mutations_change_the_scalar_result(self):
        results = subject.target_controls()
        self.assertEqual(len(results), 2)
        for result in results:
            self.assertNotEqual(result['expected'], result['mutated_relation'])
            self.assertFalse(result['captured_program_executed'])

    def test_wrong_identity_precedes_compiler_or_output_creation(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            bad = root/'wrong-node'
            bad.write_bytes(b'not the captured node')
            output = root/'unused'
            with mock.patch.object(subject.subprocess, 'check_output', side_effect=AssertionError('compiler invoked')):
                with self.assertRaisesRegex(ValueError, 'identity mismatch'):
                    subject.build(bad, root/'unused-rustc', output)
            self.assertFalse(output.exists())

    def test_existing_evidence_and_modified_fixture_precede_compiler(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            keep = root/'marker'
            keep.write_bytes(b'previous evidence')
            with mock.patch.object(subject, 'oracle', side_effect=AssertionError('must not inspect target')):
                with self.assertRaisesRegex(ValueError, 'must be new'):
                    subject.build(root/'unused', root/'unused-rustc', root)
            self.assertEqual(keep.read_bytes(), b'previous evidence')
            fixture = root/'bad-fixture'
            fixture.write_bytes(b'0\t0\t8\t524288\t0\t0\t0\n')
            with mock.patch.object(subject, 'oracle', return_value=self.expected), \
                 mock.patch.object(subject, 'FIXTURE', fixture), \
                 mock.patch.object(subject.subprocess, 'check_output', side_effect=AssertionError('compiler invoked')):
                with self.assertRaisesRegex(ValueError, 'frozen fixture differs'):
                    subject.build(root/'unused', root/'unused-rustc', root/'new')
            self.assertFalse((root/'new').exists())

import ast as _ast
from pathlib import Path as _Path
import unittest as _ut


def _load_need():
    # Extract need() by AST: importing the verifier may run it
    # against the materialised hl-node artifact.
    src = (_Path(__file__).resolve().parents[1] / "tools" / "wire_qty_rust.py").read_text()
    tree = _ast.parse(src)
    nodes = [n for n in tree.body
             if isinstance(n, _ast.FunctionDef) and n.name == "need"]
    assert len(nodes) == 1
    ns = {"EvidenceError": type("EvidenceError", (Exception,), {})}
    exec(compile(_ast.Module(body=nodes, type_ignores=[]), "wire_qty_rust.py", "exec"), ns)
    return ns


class NeedExactTests(_ut.TestCase):
    def test_need_exact(self):
        ns = _load_need()
        for args in [(1, "x"), ("false", "x"), ([1], "x"), (True, 123), (False, None)]:
            with self.assertRaisesRegex(ValueError, "exact bool condition and str message"):
                ns["need"](*args)
        ns["need"](True, "checked fact")



def _load_row():
    src = (_Path(__file__).resolve().parents[1] / "tools" / "wire_qty_rust.py").read_text()
    tree = _ast.parse(src)
    nodes = [n for n in tree.body
             if isinstance(n, _ast.FunctionDef) and n.name in ("need", "row")]
    assert len(nodes) == 2
    class _Native:
        U32 = (1 << 32) - 1
    ns = {"native": _Native}
    exec(compile(_ast.Module(body=nodes, type_ignores=[]), "wire_qty_rust.py", "exec"), ns)
    return ns["row"]


class RowExactTests(_ut.TestCase):
    def test_row_exact_scalar_cut(self):
        row = _load_row()
        for args in [(True, True, True), ("1", 1, 8), (1.5, 2.5, 3),
                     (-1, -1, -1), (0, 0, 9), (0, 0, -1),
                     (0, 1 << 64, 0), (1 << 63, 1, 8),
                     (0, 1 << 63, 8)]:
            with self.assertRaisesRegex(ValueError, "admitted scalar cut"):
                row(*args)
        self.assertEqual(row(0, 0, 0), "0\t0\t0\t0\t0\t0\t0\n")
        self.assertEqual(row(10**9, 10, 0),
                         "1000000000\t10\t0\t0\t0\t10\t0\n")
        self.assertEqual(row((1 << 63) - 1, (1 << 63) - 1, 8).split("\t")[3],
                         str(8 << 16))
