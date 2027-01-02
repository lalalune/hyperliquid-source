"""Native target evidence and payload-ctor counterfactuals."""
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import payload_ctor_static as subject
from elf_index import sections

PACKET = (Path(__file__).resolve().parents[1] / 'research' / 'work-items'
          / 'RE-015-node115-payload-constructor')


class PayloadCtorTests(unittest.TestCase):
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
        self.assertEqual(owners, {'payload_ctor', 'arc_wrap_ctor'})
        boundaries = {row['role'] for row in self.report['boundaries']}
        self.assertEqual(boundaries, {
            'collect_from_vec_b', 'map_vec_a', 'map_nested_vec',
            'insert_into_head', 'small_sort', 'large_sort',
            'drop_vec_c_snapshot', 'build_vec_b_tail',
            'collection_drop', 'registrar'})
        self.assertEqual(self.report['target_sha256'], subject.SHA)
        owner = next(r for r in self.report['owners']
                     if r['role'] == 'payload_ctor')
        self.assertEqual(owner['start'], '0x4741180')
        self.assertEqual(owner['end'], '0x4741869')
        self.assertEqual(owner['bytes'], 1769)
        self.assertEqual(
            owner['sha256'],
            '8b5d5c27780fad807407377de2a30320bd15ad6a8902c960b9d0f5ccb4955e6a')
        wrap = next(r for r in self.report['owners']
                    if r['role'] == 'arc_wrap_ctor')
        self.assertEqual(
            wrap['sha256'],
            'fe91e95a97ff89e4df3823200e2973aeb23dd05dabf5737d48ce10a74798ef9c')

    def test_slot_bindings(self):
        bindings = self.report['slot_bindings']
        self.assertEqual(bindings['alloc']['addend'], '0x6355830')
        self.assertEqual(bindings['alloc_error']['addend'], '0x141e264')
        self.assertEqual(bindings['dealloc']['addend'], '0x635de30')
        self.assertEqual(bindings['large_sort']['addend'], '0x47483e0')
        self.assertEqual(bindings['arc_wrap']['addend'], '0x4742470')
        self.assertEqual(bindings['global_cell']['addend'], '0x64ffef8')
        self.assertEqual(bindings['static_table']['addend'], '0x450150')
        self.assertEqual(bindings['registrar']['addend'], '0x474f6a0')

    def test_census_and_block(self):
        census = self.report['direct_call_census']
        self.assertEqual(census['0x4741180'], ['0x474248e'])
        self.assertEqual(census['0x4742470'], [])
        self.assertEqual(
            self.report['static_block']['words_after_relocation'],
            ['0x450150', '0x0', '0x0', '0x0'])

    def test_layouts(self):
        src = self.report['source_layout']
        self.assertEqual(src['size'], '0x50')
        self.assertEqual(len(src['fields']), 10)
        pay = self.report['payload_layout']
        self.assertEqual(pay['size'], '0x68')
        self.assertEqual(len(pay['head_struct_S']), 8)

    def test_counterfactual_terminator(self):
        with self.assertRaises(ValueError):
            subject.analyze(self.mutate(0x47413b9))

    def test_counterfactual_out_store(self):
        with self.assertRaises(ValueError):
            subject.analyze(self.mutate(0x474167b))

    def test_counterfactual_ctor_call(self):
        with self.assertRaises(ValueError):
            subject.analyze(self.mutate(0x474248f))

    def test_counterfactual_len_c_gate(self):
        with self.assertRaises(ValueError):
            subject.analyze(self.mutate(0x474132b))

    def test_counterfactual_const_block(self):
        with self.assertRaises(ValueError):
            subject.analyze(self.mutate(0x47412f3))

    def test_generate_roundtrip(self):
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / 'packet'
            subject.generate(subject.TARGET, out)
            got = json.loads((out / 'records.json').read_text(encoding='utf-8'))
            self.assertEqual(got['verdict'], self.report['verdict'])
            self.assertTrue((out / 'payload_ctor_objdump.txt').is_file())
            self.assertTrue((out / 'frames.txt').is_file())

    def test_committed_records_match(self):
        committed = PACKET / 'records.json'
        if not committed.is_file():
            raise unittest.SkipTest('packet not generated yet')
        got = json.loads(committed.read_text(encoding='utf-8'))
        self.assertEqual(got, self.report)


class ReadExactTypeTests(unittest.TestCase):
    """read() refuses inexact spellings; no node115 binary needed."""

    def setUp(self):
        self.data = bytes(range(64))
        self.real_sections = subject.sections
        subject.sections = lambda data: [
            {'type': 1, 'address': 0x1000, 'offset': 0, 'size': 64}]

    def tearDown(self):
        subject.sections = self.real_sections

    def test_genuine_read_unchanged(self):
        self.assertEqual(subject.read(self.data, 0x1004, 4),
                         (4, bytes([4, 5, 6, 7])))
        self.assertEqual(subject.read(self.data, 0x1000, 0), (0, b''))

    def test_inexact_va_and_n_refused(self):
        class SubInt(int):
            pass

        for va, n in [(True, 4), (SubInt(0x1004), 4), (float(0x1004), 4),
                      (-1, 4), (1 << 64, 4), (0x1004, True),
                      (0x1004, SubInt(4)), (0x1004, 4.0),
                      (0x1004, -1), (0x1004, -64)]:
            with self.assertRaises(ValueError, msg=(va, n)):
                subject.read(self.data, va, n)

    def test_lying_bytes_subclass_refused(self):
        class Lying(bytes):
            def __getitem__(self, key):
                return b'\xde\xad\xbe\xef'

        with self.assertRaises(ValueError):
            subject.read(Lying(self.data), 0x1004, 4)
        with self.assertRaises(ValueError):
            subject.read(bytearray(self.data), 0x1004, 4)

    def test_short_read_refused(self):
        # Section claims bytes past the end of the capture.
        subject.sections = lambda data: [
            {'type': 1, 'address': 0x1000, 'offset': 60, 'size': 64}]
        with self.assertRaises(ValueError):
            subject.read(self.data, 0x1000, 8)



import ast as _ast
from pathlib import Path as _Path
import struct as _struct
import unittest as _ut


class _B(bytes):
    pass


def _load_slot_call():
    # Extract require/_slot_call by AST: importing the verifier may
    # run it against the materialised hl-node artifact.
    src = (_Path(__file__).resolve().parents[1] / "tools" / "payload_ctor_static.py").read_text(encoding='utf-8')
    tree = _ast.parse(src)
    nodes = [n for n in tree.body
             if isinstance(n, _ast.FunctionDef) and n.name == "_slot_call"]
    assert len(nodes) == 1
    def _require(cond, msg):
        if not cond:
            raise ValueError(msg)
    ns = {"struct": _struct, "require": _require,
          "read": lambda data, site, n: (0, b"\xff\x15\x00\x00\x00\x00")}
    exec(compile(_ast.Module(body=nodes, type_ignores=[]), "payload_ctor_static.py", "exec"), ns)
    return ns


class _S(str):
    pass


def _load_pin():
    # Extract _pin() by AST: importing the verifier may run it
    # against the materialised hl-node artifact.
    src = (_Path(__file__).resolve().parents[1] / "tools" / "payload_ctor_static.py").read_text(encoding='utf-8')
    tree = _ast.parse(src)
    nodes = [n for n in tree.body
             if isinstance(n, _ast.FunctionDef) and n.name == "_pin"]
    assert len(nodes) == 1
    ns = {"EvidenceError": type("EvidenceError", (Exception,), {}),
          "DerivationError": type("DerivationError", (Exception,), {})}
    ns["read"] = lambda data, site, n: (0, b'a' * n)
    exec(compile(_ast.Module(body=nodes, type_ignores=[]), "payload_ctor_static.py", "exec"), ns)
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
        subject = importlib.import_module('payload_ctor_static')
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
