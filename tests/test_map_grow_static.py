"""Native target evidence and map-grow counterfactuals."""
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import map_grow_static as subject
from elf_index import sections

PACKET = (Path(__file__).resolve().parents[1] / 'research' / 'work-items'
          / 'RE-015-node115-map-grow')


class MapGrowTests(unittest.TestCase):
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
        self.assertEqual(owners, {'map_grow'})
        boundaries = {row['role'] for row in self.report['boundaries']}
        self.assertEqual(boundaries, {
            'prev_body', 'record_drop', 'next_body', 'map_insert'})
        self.assertEqual(self.report['target_sha256'], subject.SHA)
        owner = self.report['owners'][0]
        self.assertEqual(owner['start'], '0x4742aa0')
        self.assertEqual(owner['end'], '0x4743347')
        self.assertEqual(owner['bytes'], 2215)
        self.assertEqual(
            owner['sha256'],
            'dddec9130ff0171ebc861ae72351d0e4d846e76cbbd9811c5bed5d56d0ac4a67')
        nxt = next(r for r in self.report['boundaries']
                   if r['role'] == 'next_body')
        self.assertEqual(
            nxt['sha256'],
            'bc09ee782d62721d2cbc93cc2e52d6f447caebbf7ef36da19f5ae89cfef84ae4')

    def test_slot_bindings(self):
        bindings = self.report['slot_bindings']
        self.assertEqual(bindings['alloc']['addend'], '0x6355830')
        self.assertEqual(bindings['alloc_error']['addend'],
                         '0x141e251')
        self.assertEqual(bindings['dealloc']['addend'], '0x635de30')
        self.assertEqual(bindings['memmove']['name'], 'memmove')
        self.assertEqual(bindings['memset']['name'], 'memset')
        self.assertEqual(bindings['panic_fmt']['addend'],
                         '0x1680e80')
        self.assertEqual(bindings['grow_fn']['addend'], '0x4742aa0')

    def test_census_and_models(self):
        self.assertEqual(self.report['direct_call_census'],
                         {'0x4742aa0': []})
        self.assertEqual(self.report['slot_call_census'],
                         {'0x64eaf78': ['0x474ba06']})
        self.assertEqual(self.report['empty_key_hash'],
                         '0xaf64724c8602eb6e')
        self.assertEqual(self.report['panic_message']['text'],
                         'Hash table capacity overflow')
        cap = self.report['capacity_model']['capacity_of_buckets']
        self.assertEqual(cap['16'], 14)
        self.assertEqual(cap['128'], 112)
        buckets = self.report['capacity_model'][
            'buckets_for_requested']
        self.assertEqual(buckets['15'], 32)
        self.assertEqual(buckets['113'], 256)
        self.assertEqual(subject.capacity(8), 7)
        self.assertEqual(subject.buckets_for(28), 32)
        self.assertEqual(subject.buckets_for(29), 64)

    def test_layouts(self):
        self.assertEqual(len(self.report['map_rewrites']), 3)
        self.assertEqual(len(self.report['phases']), 9)
        self.assertIn('rdx', self.report['call_args'])
        self.assertIn('overwritten', self.report['third_argument'])

    def test_counterfactual_items_load(self):
        with self.assertRaises(ValueError):
            subject.analyze(self.mutate(0x4742ab3))

    def test_counterfactual_div7_magic(self):
        with self.assertRaises(ValueError):
            subject.analyze(self.mutate(0x4742b65))

    def test_counterfactual_install_mask(self):
        with self.assertRaises(ValueError):
            subject.analyze(self.mutate(0x47432c8))

    def test_counterfactual_alloc_call(self):
        with self.assertRaises(ValueError):
            subject.analyze(self.mutate(0x4742bf3))

    def test_counterfactual_ctrl_store_new(self):
        with self.assertRaises(ValueError):
            subject.analyze(self.mutate(0x4742de5))

    def test_generate_roundtrip(self):
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / 'packet'
            subject.generate(subject.TARGET, out)
            got = json.loads((out / 'records.json').read_text())
            self.assertEqual(got['verdict'], self.report['verdict'])
            self.assertTrue((out / 'map_grow_objdump.txt').is_file())
            self.assertTrue((out / 'frames.txt').is_file())

    def test_committed_records_match(self):
        committed = PACKET / 'records.json'
        if not committed.is_file():
            raise unittest.SkipTest('packet not generated yet')
        got = json.loads(committed.read_text())
        self.assertEqual(got, self.report)


class ExactWidthControls(unittest.TestCase):
    """capacity/buckets_for qword spellings (no binary needed)."""

    def test_genuine_unchanged(self):
        self.assertEqual(subject.capacity(1), 0)
        self.assertEqual(subject.capacity(16), 14)
        self.assertEqual(subject.capacity(128), 112)
        self.assertEqual(subject.buckets_for(0), 4)
        self.assertEqual(subject.buckets_for(15), 32)
        self.assertEqual(subject.buckets_for(113), 256)

    def test_degenerate_zero_buckets(self):
        # mask == -1 wraps B to 0; capacity word is zero.
        self.assertEqual(subject.capacity(0), 0)

    def test_rejects_non_exact_and_out_of_width(self):
        class Count(int):
            pass
        for bad in (True, 1.0, Count(16), -8, 1 << 64, '16'):
            with self.assertRaises(ValueError):
                subject.capacity(bad)
        for bad in (True, 3.5, Count(15), -1, '15',
                    0x2000000000000000, 1 << 64):
            with self.assertRaises(ValueError):
                subject.buckets_for(bad)



import ast as _ast
from pathlib import Path as _Path
import struct as _struct
import unittest as _ut


class _B(bytes):
    pass


def _load_slot_call():
    # Extract require/_slot_call by AST: importing the verifier may
    # run it against the materialised hl-node artifact.
    src = (_Path(__file__).resolve().parents[1] / "tools" / "map_grow_static.py").read_text()
    tree = _ast.parse(src)
    nodes = [n for n in tree.body
             if isinstance(n, _ast.FunctionDef) and n.name == "_slot_call"]
    assert len(nodes) == 1
    def _require(cond, msg):
        if not cond:
            raise ValueError(msg)
    ns = {"struct": _struct, "require": _require,
          "read": lambda data, site, n: (0, b"\xff\x15\x00\x00\x00\x00")}
    exec(compile(_ast.Module(body=nodes, type_ignores=[]), "map_grow_static.py", "exec"), ns)
    return ns


class _S(str):
    pass


def _load_pin():
    # Extract _pin() by AST: importing the verifier may run it
    # against the materialised hl-node artifact.
    src = (_Path(__file__).resolve().parents[1] / "tools" / "map_grow_static.py").read_text()
    tree = _ast.parse(src)
    nodes = [n for n in tree.body
             if isinstance(n, _ast.FunctionDef) and n.name == "_pin"]
    assert len(nodes) == 1
    ns = {"EvidenceError": type("EvidenceError", (Exception,), {}),
          "DerivationError": type("DerivationError", (Exception,), {})}
    ns["read"] = lambda data, site, n: (0, b'a' * n)
    exec(compile(_ast.Module(body=nodes, type_ignores=[]), "map_grow_static.py", "exec"), ns)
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
        subject = importlib.import_module('map_grow_static')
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
