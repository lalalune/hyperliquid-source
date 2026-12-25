import hashlib
import json
from pathlib import Path
import struct
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from u32_varint_reader_static import (PACKET, SHA, SIZE, SLOW_SLOT,
                                      TARGET, analyze,
                                      fast_marker_outcome, generate,
                                      slow_outcome)
from elf_index import sections


def payload(path):
    return json.loads(Path(path).read_text())


class U32VarintReaderStaticTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not TARGET.exists() or TARGET.stat().st_size != SIZE:
            raise unittest.SkipTest('pinned node115 target is not '
                                    'materialised')
        cls.data = TARGET.read_bytes()
        if hashlib.sha256(cls.data).hexdigest() != SHA:
            raise unittest.SkipTest('target digest is not the pinned '
                                    'node115 distribution')
        cls.retained = payload(PACKET / 'records.json')
        cls.payload = analyze(cls.data)
        cls.regenerated = generate(TARGET, tempfile.mkdtemp())

    def mutated(self, va, delta, value):
        data = bytearray(self.data)
        offset = self.offset_of(va)
        data[offset + delta] = value
        return data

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
        for name in ('frames.txt', 'copy_a.objdump.txt',
                     'copy_b.objdump.txt', 'slow_path.objdump.txt'):
            self.assertEqual((regen_dir / name).read_bytes(),
                             (PACKET / name).read_bytes(), name)

    def test_fast_marker_table_for_every_marker(self):
        classes = self.payload['fast_route']['marker_classes']
        by_marker = {}
        for row in classes:
            if 'markers' in row:
                lo, hi = row['markers'].split('..')
                for marker in range(int(lo), int(hi) + 1):
                    by_marker[marker] = {k: v for k, v in row.items()
                                         if k != 'markers'}
            else:
                by_marker[row['marker']] = {k: v for k, v in row.items()
                                            if k != 'marker'}
        self.assertEqual(len(by_marker), 256)
        for marker in range(256):
            self.assertEqual(by_marker[marker],
                             fast_marker_outcome(marker), marker)
        # The width boundary: marker 253 is a u64 payload for the
        # claimed u64 reader but an error here, consuming nothing.
        self.assertEqual(fast_marker_outcome(253),
                         {'outcome': 'error', 'field1': 2, 'field2': 3,
                          'consumed': 0})
        self.assertEqual(fast_marker_outcome(252)['consumed'], 5)
        self.assertEqual(fast_marker_outcome(251)['consumed'], 3)

    def test_slow_grid_matches_model(self):
        grid = self.payload['slow_path']['grid']
        self.assertEqual(len(grid), 49)
        for row in grid:
            model = slow_outcome(row['marker'], row['total_remaining'])
            self.assertEqual({k: row[k] for k in model}, model, row)
        # Shortfall arithmetic: a 252 marker with 3 bytes in total
        # needs 2 more and consumes only the marker; with 0 bytes the
        # marker is not even read and 1 is needed.
        self.assertEqual(slow_outcome(252, 3),
                         {'outcome': 'need', 'additional': 2,
                          'consumed': 1})
        self.assertEqual(slow_outcome(252, 0),
                         {'outcome': 'need', 'additional': 1,
                          'consumed': 0})
        # Slow-path errors consume the marker, fast-path errors do not.
        self.assertEqual(slow_outcome(253, 4)['consumed'], 1)
        self.assertEqual(fast_marker_outcome(253)['consumed'], 0)

    def test_charge_and_route_facts(self):
        charge = self.payload['charge']
        self.assertEqual(charge['amount'], 4)
        self.assertTrue(charge['stored_before_limit_compare'])
        self.assertEqual(self.payload['fast_route']['requires'],
                         'remaining > 4')
        state = self.payload['reader_state']
        self.assertIn('+0x20', state['charged_count'])
        self.assertIn('+0x18', state['remaining'])

    def test_copies_and_callers(self):
        owners = {o['role']: o for o in self.payload['owners']}
        self.assertEqual(owners['copy_a']['bytes'], 243)
        self.assertEqual(owners['copy_b']['bytes'], 243)
        self.assertEqual(owners['slow_path']['bytes'], 293)
        calls = self.payload['call_sites']
        self.assertEqual(len(calls['copy_a']), 16)
        self.assertEqual(len(calls['copy_b']), 11)
        self.assertEqual(calls['slow_path'], [])
        self.assertEqual(self.payload['slow_slot_references'],
                         ['0x2cd7a60', '0x58211f0'])
        self.assertFalse(self.payload['captured_code_executed'])

    def test_charge_increment_counterfactual(self):
        data = self.mutated(0x5821164, 3, 0x08)
        with self.assertRaisesRegex(ValueError,
                                    'mode-1 charge increment 4'):
            analyze(bytes(data))

    def test_marker_boundary_counterfactual(self):
        data = self.mutated(0x2cd79fa, 2, 0xfa)
        with self.assertRaisesRegex(ValueError, 'marker boundary 251'):
            analyze(bytes(data))

    def test_dispatch_table_counterfactual(self):
        data = bytearray(self.data)
        data[self.offset_of(0x935bcc) + 8] ^= 0x01
        with self.assertRaisesRegex(ValueError,
                                    'dispatch table targets changed'):
            analyze(bytes(data))

    def test_fd_error_code_counterfactual(self):
        data = self.mutated(0x2cd7a8b, 1, 0x05)
        with self.assertRaisesRegex(ValueError,
                                    'marker 253 error field2 3'):
            analyze(bytes(data))

    def test_slow_width_counterfactual(self):
        data = self.mutated(0x58224f7, 3, 0x04)
        with self.assertRaisesRegex(ValueError,
                                    'marker 251 total width 3'):
            analyze(bytes(data))

    def test_slow_slot_relocation_counterfactual(self):
        data = bytearray(self.data)
        sec = next(s for s in sections(self.data)
                   if s['name'] == '.rela.dyn')
        for off in range(sec['offset'], sec['offset'] + sec['size'], 24):
            r_offset, _, _ = struct.unpack_from('<QQq', self.data, off)
            if r_offset == SLOW_SLOT:
                struct.pack_into('<q', data, off + 16, 0x58225c0)
                break
        else:
            self.fail('slow slot relocation not found')
        with self.assertRaisesRegex(ValueError,
                                    'slow-path slot relocation changed'):
            analyze(bytes(data))

    def test_frame_record_counterfactual(self):
        data = self.mutated(0xd8bc2c, 24, 0x42)
        with self.assertRaisesRegex(ValueError, 'frame records changed'):
            analyze(bytes(data))

    def test_public_identity_rejection(self):
        output = Path(tempfile.mkdtemp()) / 'packet'
        wrong = Path(tempfile.mkdtemp()) / 'wrong'
        wrong.write_bytes(self.data[:SIZE // 2])
        with self.assertRaisesRegex(ValueError, 'pinned node115'):
            generate(wrong, output)
        self.assertFalse(output.exists())



class ExactMarkerOperands(unittest.TestCase):
    def test_aliased_marker_and_total_refused(self):
        # True/253.0 aliased markers 1/253, -1 read as a value,
        # 256 crashed with KeyError, and a bool/negative total
        # fabricated the shortfall count.
        for bad in (True, 253.0, -1, 256, '251'):
            with self.assertRaises(ValueError):
                fast_marker_outcome(bad)
            with self.assertRaises(ValueError):
                slow_outcome(bad, 5)
        for bad_total in (True, -1, 2.0):
            with self.assertRaises(ValueError):
                slow_outcome(251, bad_total)
        self.assertEqual(slow_outcome(251, 0),
                         {'outcome': 'need', 'additional': 1,
                          'consumed': 0})
        self.assertEqual(fast_marker_outcome(251)['consumed'], 3)


class RequireExactTests(unittest.TestCase):
    def test_require_exact_bool_and_str(self):
        import u32_varint_reader_static as mod
        for condition in (1, 0, 'false', '', None, [1]):
            with self.assertRaisesRegex(ValueError, 'exact bool'):
                mod.require(condition, 'checked fact')
        for message in (123, None, b'x'):
            with self.assertRaisesRegex(ValueError, 'exact str'):
                mod.require(True, message)
        mod.require(True, 'checked fact')
        with self.assertRaisesRegex(ValueError, 'checked fact'):
            mod.require(False, 'checked fact')



import ast as _ast
from pathlib import Path as _Path
import unittest as _ut


def _load_pin():
    # Extract pin() by AST: importing the verifier may run it
    # against the materialised hl-node artifact.
    src = (_Path(__file__).resolve().parents[1] / "tools" / "u32_varint_reader_static.py").read_text()
    tree = _ast.parse(src)
    nodes = [n for n in tree.body
             if isinstance(n, _ast.FunctionDef) and n.name in ['pin', 'require']]
    assert {n.name for n in nodes} == {'pin', 'require'}
    ns = {"PASS": 0, "FAIL": 0, "passes": [], "FAILURES": []}
    exec(compile(_ast.Module(body=nodes, type_ignores=[]), "u32_varint_reader_static.py", "exec"), ns)
    return ns


class PinExactTests(_ut.TestCase):
    def test_pin_exact(self):
        ns = _load_pin()
        for args in [("ab", 0, "a", "x"), (bytearray(b"ab"), 0, bytearray(b"a"), "x"), (b"ab", True, b"b", "x"), (b"ab", 0, b"a", 123)]:
            with self.assertRaisesRegex(ValueError, "exact"):
                ns["pin"](*args)
        ns["pin"](b"ab", 0, b"a", "checked pin")



import ast as _ast
from pathlib import Path as _Path
import struct as _struct
import unittest as _ut


class _B(bytes):
    pass


def _load_read():
    # Extract read by AST with its section lookup stubbed: importing
    # the verifier may run it against the materialised hl-node artifact.
    src = (_Path(__file__).resolve().parents[1] / "tools" / "u32_varint_reader_static.py").read_text()
    tree = _ast.parse(src)
    nodes = [n for n in tree.body
             if isinstance(n, _ast.FunctionDef) and n.name == "read"]
    assert len(nodes) == 1
    ns = {"struct": _struct,
          "sections": lambda data: [{"type": 1, "address": 0, "offset": 0,
                                     "size": 0x100, "name": ".text"}],
          "va2off": lambda data, va: va,
          "require": lambda c, msg: (_ for _ in ()).throw(ValueError(msg)) if not c else None,
          "parse_loads": lambda data: [(0, 0, 0x100)],
          "hx": lambda v: "0x%x" % v}
    exec(compile(_ast.Module(body=nodes, type_ignores=[]), "u32_varint_reader_static.py", "exec"), ns)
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



class RequireSurrogate2145Test(unittest.TestCase):
    def test_require_refuses_surrogate_message_2145(self):
        # An exact str holding a lone surrogate passed the type
        # gate, so the refusal carried text that cannot be
        # written as UTF-8 instead of refusing the message.
        import u32_varint_reader_static as _mod2145
        for ok in (True, False):
            with self.assertRaises(ValueError):
                _mod2145.require(ok, '\ud800')
        _mod2145.require(True, 'checked fact')


class ExtentBoundsTests(_ut.TestCase):
    def test_read_negative_or_wrapping_extent_refused(self):
        # A negative n shrank va + n past the mapping test and
        # returned b''; va/n are qword address/extent values.
        ns = _load_read()
        for va, n in ((4, -1), (4, -4), (-1, 2), (1 << 64, 0),
                      (0, (1 << 64) + 1), ((1 << 64) - 1, 2)):
            with self.assertRaisesRegex(ValueError, 'qword va/n'):
                ns['read'](bytes(range(16)), va, n)
        self.assertEqual(ns['read'](bytes(range(16)), 0, 2),
                         (0, b'\x00\x01'))
        self.assertEqual(ns['read'](bytes(range(16)), 0, 0), (0, b''))

    def test_pin_vacuous_or_out_of_bounds_refused(self):
        # An empty expected pinned vacuously at any rel, even past
        # the body, and a blank label recorded no fact.
        ns = _load_pin()
        for args in ((b'ab', -1, b'b', 'x'), (b'ab', 2, b'', 'x'),
                     (b'ab', 99, b'', 'x'), (b'ab', 1, b'bc', 'x'),
                     (b'ab', 0, b'a', ''), (b'ab', 0, b'a', '  ')):
            with self.assertRaisesRegex(ValueError, 'in-bounds'):
                ns['pin'](*args)
        ns['pin'](b'ab', 1, b'b', 'checked pin')


class OutputAliasTests(unittest.TestCase):
    def test_report_name_aliased_to_binary_refuses(self):
        # A report name hardlinked/symlinked to the pinned
        # binary (or the binary filed under a report name)
        # would be truncated by the report write. Refusal
        # lands before mkdir or any output write, and the
        # binary bytes stay untouched.
        import importlib.util
        import os
        import sys
        import tempfile
        from pathlib import Path
        root_dir = Path(__file__).resolve().parents[1]
        sys.path[:0] = [str(root_dir), str(root_dir / 'tools')]
        spec = importlib.util.spec_from_file_location(
            'u32_varint_reader_static_alias_subject',
            root_dir / 'tools' / 'u32_varint_reader_static.py')
        subject = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(subject)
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
