import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from limit_writers_static import (OWNERS, PACKET, SHA, SIZE,
                                  TARGET, analyze, generate)
from elf_index import sections


def payload(path):
    return json.loads(Path(path).read_text())


class LimitWritersStaticTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not TARGET.exists() or TARGET.stat().st_size != SIZE:
            raise unittest.SkipTest('pinned node115 target is not '
                                    'materialised')
        cls.data = TARGET.read_bytes()
        if hashlib.sha256(cls.data).hexdigest() != SHA:
            raise unittest.SkipTest('target digest is not the '
                                    'pinned node115 distribution')
        cls.retained = payload(PACKET / 'records.json')
        cls.payload = analyze(cls.data)
        cls.regenerated = generate(TARGET, tempfile.mkdtemp())

    def mutated(self, va, delta=0):
        data = bytearray(self.data)
        offset = self.offset_of(va)
        data[offset + delta] ^= 0xFF
        return bytes(data)

    def offset_of(self, va):
        for s in sections(self.data):
            if (s['type'] != 8 and s['address'] <= va
                    < s['address'] + s['size']):
                return s['offset'] + va - s['address']
        raise AssertionError('unmapped va')

    def test_native_regeneration_matches_retained_packet(self):
        self.assertEqual(self.regenerated, self.retained)
        self.assertEqual(self.payload, self.retained)
        regen_dir = Path(tempfile.mkdtemp())
        generate(TARGET, regen_dir)
        for name in ('frames.txt', 'record_helper_b.objdump.txt'):
            self.assertEqual((regen_dir / name).read_bytes(),
                             (PACKET / name).read_bytes(), name)

    def test_five_owners(self):
        self.assertEqual(len(self.payload['owners']), 5)
        roles = {o['role'] for o in self.payload['owners']}
        self.assertEqual(roles, set(OWNERS))

    def test_bulk_limit_is_byte_selected(self):
        text = self.payload['bulk_limit_value']
        self.assertIn('1000', text)
        self.assertIn('4000000000', text)
        for role in ('bulk_a', 'bulk_b'):
            d = self.payload['dispatchers'][role]
            self.assertIn('entry rsi', d['object'], role)
        self.assertEqual(
            self.payload['dispatchers']['bulk_a']['limit_field'],
            '+0x220')
        self.assertEqual(
            self.payload['dispatchers']['bulk_b']['limit_field'],
            '+0xc40')

    def test_twin_limit_formula(self):
        text = self.payload['twin_limit_value']
        for needle in ('120', '10000', '1000000000', '10000000'):
            self.assertIn(needle, text)
        for role in ('twin_a', 'twin_b'):
            d = self.payload['dispatchers'][role]
            self.assertEqual(d['case_values']['tag_2'], 120, role)
            self.assertEqual(d['case_values']['tag_1'], 10000,
                             role)
        self.assertEqual(
            self.payload['dispatchers']['twin_a']['limit_field'],
            '+0x180')
        self.assertEqual(
            self.payload['dispatchers']['twin_b']['limit_field'],
            '+0xa60')

    def test_caller_census(self):
        census = self.payload['call_census']
        self.assertEqual(
            len(census['top_bulk_a']['direct_calls']), 2)
        self.assertEqual(
            len(census['top_twin_a']['direct_calls']), 2)
        self.assertEqual(
            len(census['top_bulk_b']['direct_calls']), 1)
        self.assertEqual(
            len(census['top_twin_b']['direct_calls']), 2)
        for name, rec in census.items():
            self.assertEqual(rec['lea_references'], [], name)

    def test_record_helper_b_never_stores_first_qword(self):
        rec = self.payload['record_helper_b']
        self.assertNotIn('+0x0', rec['stores'])
        self.assertIn('no store to +0x0', rec['first_qword'])

    def test_tail_slots(self):
        self.assertEqual(len(self.payload['tail_slots']), 8)

    def test_counterfactual_final_store_bulk_a(self):
        with self.assertRaises(ValueError):
            analyze(self.mutated(0x2b6874d, 3))

    def test_counterfactual_bulk_selection(self):
        with self.assertRaises(ValueError):
            analyze(self.mutated(0x2b686fc, 1))

    def test_counterfactual_twin_case_constant(self):
        with self.assertRaises(ValueError):
            analyze(self.mutated(0x2b6a82e, 2))

    def test_counterfactual_twin_limit_load(self):
        with self.assertRaises(ValueError):
            analyze(self.mutated(0x5a6b881, 3))

    def test_counterfactual_tail_slot(self):
        with self.assertRaises(ValueError):
            analyze(self.mutated(0x604ac4 + 40, 0))



class RequireExactTests(unittest.TestCase):
    def test_require_exact_bool_and_str(self):
        import limit_writers_static as mod
        for condition in (1,0,'false','',None,[1]):
            with self.assertRaisesRegex(ValueError,'exact bool'):
                mod.require(condition,'checked fact')
        for message in (123,None,b'x'):
            with self.assertRaisesRegex(ValueError,'exact str'):
                mod.require(True,message)
        mod.require(True,'checked fact')
        with self.assertRaisesRegex(ValueError,'checked fact'):
            mod.require(False,'checked fact')


import ast as _ast
from pathlib import Path as _Path
import unittest as _ut


def _load_pin():
    # Extract pin() by AST: importing the verifier may run it
    # against the materialised hl-node artifact.
    src = (_Path(__file__).resolve().parents[1] / "tools" / "limit_writers_static.py").read_text()
    tree = _ast.parse(src)
    nodes = [n for n in tree.body
             if isinstance(n, _ast.FunctionDef) and n.name in ['pin', 'require']]
    assert {n.name for n in nodes} == {'pin', 'require'}
    ns = {"PASS": 0, "FAIL": 0, "passes": [], "FAILURES": []}
    exec(compile(_ast.Module(body=nodes, type_ignores=[]), "limit_writers_static.py", "exec"), ns)
    return ns


class PinExactTests(_ut.TestCase):
    def test_pin_exact(self):
        ns = _load_pin()
        for args in [("ab", 0, "a", "x"), (bytearray(b"ab"), 0, bytearray(b"a"), "x"), (b"ab", True, b"b", "x"), (b"ab", 0, b"a", 123)]:
            with self.assertRaisesRegex(ValueError, "exact"):
                ns["pin"](*args)
        ns["pin"](b"ab", 0, b"a", "checked pin")



import ast as _ast
import mmap as _mmap
from pathlib import Path as _Path
import struct as _struct
import unittest as _ut


class _B(bytes):
    pass


def _load_read():
    # Extract read by AST with its section lookup stubbed: importing
    # the verifier may run it against the materialised hl-node artifact.
    src = (_Path(__file__).resolve().parents[1] / "tools" / "limit_writers_static.py").read_text()
    tree = _ast.parse(src)
    nodes = [n for n in tree.body
             if isinstance(n, _ast.FunctionDef) and n.name == "read"]
    assert len(nodes) == 1
    ns = {"struct": _struct, "mmap": _mmap,
          "sections": lambda data: [{"type": 1, "address": 0, "offset": 0,
                                     "size": 0x100, "name": ".text"}],
          "va2off": lambda data, va: va,
          "require": lambda c, msg: (_ for _ in ()).throw(ValueError(msg)) if not c else None,
          "parse_loads": lambda data: [(0, 0, 0x100)],
          "hx": lambda v: "0x%x" % v}
    exec(compile(_ast.Module(body=nodes, type_ignores=[]), "limit_writers_static.py", "exec"), ns)
    return ns


class ReadExactTests(_ut.TestCase):
    def test_read_exact(self):
        ns = _load_read()
        for args in [(bytearray(b"\x01\x02\x03\x04"), 0, 2),
                     (_B(b"\x01\x02\x03\x04"), 0, 2),
                     (b"\x01\x02\x03\x04", True, 2),
                     (b"\x01\x02\x03\x04", 0, True)]:
            with self.assertRaisesRegex(ValueError, "exact"):
                ns["read"](*args)
        ns["read"](b"\x01\x02\x03\x04", 0, 2)
        mapped = _mmap.mmap(-1, 4)
        mapped[:] = b"\x01\x02\x03\x04"
        self.assertEqual(ns["read"](mapped, 1, 2), (1, b"\x02\x03"))



class RequireSurrogate2115Test(unittest.TestCase):
    def test_require_refuses_surrogate_message_2115(self):
        # An exact str holding a lone surrogate passed the type
        # gate, so the refusal carried text that cannot be
        # written as UTF-8 instead of refusing the message.
        import limit_writers_static as _mod2115
        for ok in (True, False):
            with self.assertRaises(ValueError):
                _mod2115.require(ok, '\ud800')
        _mod2115.require(True, 'checked fact')


class OutputAliasTests(unittest.TestCase):
    def test_report_name_aliased_to_binary_refuses(self):
        # A report name hardlinked/symlinked to the pinned
        # binary (or the binary filed under a report name)
        # would be truncated by the report write. Refusal
        # lands before identity reading or any output write,
        # and the binary bytes stay untouched.
        import importlib
        import os
        subject = importlib.import_module('limit_writers_static')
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
