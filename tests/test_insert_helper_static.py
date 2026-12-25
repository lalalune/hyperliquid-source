"""Native target evidence and insert-helper counterfactuals."""
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import insert_helper_static as subject
from elf_index import sections

PACKET = (Path(__file__).resolve().parents[1] / 'research' / 'work-items'
          / 'RE-015-node115-insert-helper')


class InsertHelperTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not subject.TARGET.is_file() or \
                subject.TARGET.stat().st_size != 105896032:
            raise unittest.SkipTest('materialized node115 required')
        cls.data = subject.TARGET.read_bytes()
        if hashlib.sha256(cls.data).hexdigest() != subject.SHA:
            raise ValueError('wrong node115 capture')
        cls.secs = sections(cls.data)
        cls.report = subject.analyze(cls.data)

    def offset(self, va):
        s = next(s for s in self.secs
                 if s['type'] != 8
                 and s['address'] <= va < s['address'] + s['size'])
        return s['offset'] + va - s['address']

    def mutate(self, va, value=None):
        b = bytearray(self.data)
        o = self.offset(va)
        b[o] = b[o] ^ 1 if value is None else value
        return bytes(b)

    def test_analysis_shape(self):
        owners = {row['role'] for row in self.report['owners']}
        self.assertEqual(owners, {'insert_helper'})
        boundaries = {row['role'] for row in self.report['boundaries']}
        self.assertEqual(boundaries, {
            'payload_ctor', 'searcher_next', 'map_insert',
            'record_drop', 'vec_grow', 'cleanup_drop'})
        self.assertEqual(self.report['target_sha256'], subject.SHA)
        owner = self.report['owners'][0]
        self.assertEqual(owner['start'], '0x4741960')
        self.assertEqual(owner['end'], '0x4742124')
        self.assertEqual(owner['bytes'], 1988)
        self.assertEqual(
            owner['sha256'],
            '19ab10dcba77aea7e558737bddc7bace985b7d49bc254b69d731e23bb805136d')
        ctor = next(r for r in self.report['boundaries']
                    if r['role'] == 'payload_ctor')
        self.assertEqual(
            ctor['sha256'],
            '8b5d5c27780fad807407377de2a30320bd15ad6a8902c960b9d0f5ccb4955e6a')

    def test_slot_bindings(self):
        bindings = self.report['slot_bindings']
        self.assertEqual(bindings['searcher_build']['addend'], '0x167ff90')
        self.assertEqual(bindings['slice_error']['addend'], '0x16806c0')
        self.assertEqual(bindings['alloc']['addend'], '0x6355830')
        self.assertEqual(bindings['dealloc']['addend'], '0x635de30')
        self.assertEqual(bindings['alloc_error']['addend'], '0x141e264')
        self.assertEqual(bindings['bcmp']['name'], 'bcmp')
        self.assertEqual(bindings['memcpy']['name'], 'memcpy')

    def test_census_block_and_hash(self):
        census = self.report['direct_call_census']
        self.assertEqual(census['0x4741960'],
                         ['0x47414e0', '0x4741ccf', '0x4741e86'])
        self.assertEqual(
            self.report['static_block']['words_after_relocation'],
            ['0x450150', '0x0', '0x0', '0x0'])
        self.assertEqual(self.report['needle']['bytes'], '::')
        self.assertEqual(self.report['empty_head_hash'],
                         '0xaf64724c8602eb6e')

    def test_layouts(self):
        reads = self.report['s_fields_read']
        self.assertEqual(len(reads), 6)
        self.assertEqual(reads[-1]['offset'], '0x38')
        self.assertEqual(len(self.report['phases']), 6)
        self.assertIn('r9', self.report['call_args'])

    def test_counterfactual_fnv_basis(self):
        with self.assertRaises(ValueError):
            subject.analyze(self.mutate(0x4741a55))

    def test_counterfactual_result_tag(self):
        with self.assertRaises(ValueError):
            subject.analyze(self.mutate(0x47419be))

    def test_counterfactual_self_call(self):
        with self.assertRaises(ValueError):
            subject.analyze(self.mutate(0x4741cd0))

    def test_counterfactual_insert_result(self):
        with self.assertRaises(ValueError):
            subject.analyze(self.mutate(0x4742031))

    def test_counterfactual_s38_dispatch(self):
        with self.assertRaises(ValueError):
            subject.analyze(self.mutate(0x4741a17))

    def test_generate_roundtrip(self):
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / 'packet'
            subject.generate(subject.TARGET, out)
            got = json.loads((out / 'records.json').read_text())
            self.assertEqual(got['verdict'], self.report['verdict'])
            self.assertTrue((out / 'insert_helper_objdump.txt').is_file())
            self.assertTrue((out / 'frames.txt').is_file())

    def test_committed_records_match(self):
        committed = PACKET / 'records.json'
        if not committed.is_file():
            raise unittest.SkipTest('packet not generated yet')
        got = json.loads(committed.read_text())
        self.assertEqual(got, self.report)


class ExactReadTests(unittest.TestCase):
    # Refusals happen before section parsing, so no binary needed.
    def test_read_rejects_non_exact_operands(self):
        class SubInt(int):
            pass

        class SubBytes(bytes):
            pass

        data = bytes(16)
        cases = [
            (bytearray(data), 0x1000, 2),
            (SubBytes(data), 0x1000, 2),
            (data, True, 2),
            (data, SubInt(0x1000), 2),
            (data, 4096.0, 2),
            (data, 'x', 1),
            (data, -1, 2),
            (data, 1 << 64, 1),
            (data, 0x1000, True),
            (data, 0x1000, SubInt(2)),
            # Negative n used to slice back from the buffer end.
            (data, 0x1000, -1),
            (data, (1 << 64) - 1, 2),
        ]
        for args in cases:
            with self.assertRaises(ValueError, msg=repr(args)):
                subject.read(*args)



import ast as _ast
from pathlib import Path as _Path
import struct as _struct
import unittest as _ut


class _B(bytes):
    pass


def _load_slot_call():
    # Extract require/_slot_call by AST: importing the verifier may
    # run it against the materialised hl-node artifact.
    src = (_Path(__file__).resolve().parents[1] / "tools" / "insert_helper_static.py").read_text()
    tree = _ast.parse(src)
    nodes = [n for n in tree.body
             if isinstance(n, _ast.FunctionDef) and n.name == "_slot_call"]
    assert len(nodes) == 1
    def _require(cond, msg):
        if not cond:
            raise ValueError(msg)
    ns = {"struct": _struct, "require": _require,
          "read": lambda data, site, n: (0, b"\xff\x15\x00\x00\x00\x00")}
    exec(compile(_ast.Module(body=nodes, type_ignores=[]), "insert_helper_static.py", "exec"), ns)
    return ns


class _S(str):
    pass


def _load_pin():
    # Extract _pin() by AST: importing the verifier may run it
    # against the materialised hl-node artifact.
    src = (_Path(__file__).resolve().parents[1] / "tools" / "insert_helper_static.py").read_text()
    tree = _ast.parse(src)
    nodes = [n for n in tree.body
             if isinstance(n, _ast.FunctionDef) and n.name == "_pin"]
    assert len(nodes) == 1
    ns = {"EvidenceError": type("EvidenceError", (Exception,), {}),
          "DerivationError": type("DerivationError", (Exception,), {})}
    ns["read"] = lambda data, site, n: (0, b'a' * n)
    exec(compile(_ast.Module(body=nodes, type_ignores=[]), "insert_helper_static.py", "exec"), ns)
    return ns


class PinExactTests(_ut.TestCase):
    def test_pin_exact(self):
        ns = _load_pin()
        for args in [(bytearray(b'ab'), 0, b'a', 'x'), (b'ab', True, b'a', 'x'), (b'ab', 0, bytearray(b'a'), 'x'), (b'ab', 0, _B(b'a'), 'x'), (b'ab', 0, b'a', 123)]:
            with self.assertRaisesRegex(ValueError, "exact"):
                ns["_pin"](*args)
        ns['_pin'](b'ab', 0, b'a', 'checked pin')


class SlotCallExactTests(_ut.TestCase):
    def test_slot_call_exact(self):
        ns = _load_slot_call()
        for args in [(bytearray(b'ab'), 0x1000, 0x1006, 'x'), (_B(b'ab'), 0x1000, 0x1006, 'x'), (b'ab', True, 7, 'x'), (b'ab', -5, True, 'x'), (b'ab', 0x1000, 0x1006, 123)]:
            with self.assertRaisesRegex(ValueError, "exact"):
                ns["_slot_call"](*args)
        ns["_slot_call"](b"ab", 0x1000, 0x1006, "checked slot call")



class OutputAliasTests(unittest.TestCase):
    def test_report_name_aliased_to_binary_refuses(self):
        # A report name hardlinked/symlinked to the pinned
        # binary (or the binary filed under a report name)
        # would be truncated by the report write. Refusal
        # lands before identity reading or any output write,
        # and the binary bytes stay untouched.
        import importlib
        import os
        subject = importlib.import_module('insert_helper_static')
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            binary = root / 'hl-node'
            binary.write_bytes(b'pinned-binary')
            for kind in ('hardlink', 'symlink'):
                output = root / ('out-' + kind)
                output.mkdir()
                if kind == 'hardlink':
                    os.link(binary, output / 'records.json')
                else:
                    os.symlink(binary, output / 'records.json')
                with self.assertRaisesRegex(
                        ValueError, 'overwrite the pinned binary'):
                    subject.generate(binary, output)
                self.assertEqual(binary.read_bytes(),
                                 b'pinned-binary')
            plain = root / 'plain'
            subject._refuse_output_alias(
                binary, plain, ('records.json',))
            self.assertFalse(plain.exists())


if __name__ == '__main__':
    unittest.main()
