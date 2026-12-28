"""Static unsigned-reduction and actual startup caller controls."""
import hashlib
import itertools
import json
from pathlib import Path
import struct
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import startup_end_height_static as subject


class StartupEndHeightTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not subject.TARGET.is_file() or subject.TARGET.stat().st_size != 105896032:
            raise unittest.SkipTest('materialized node115 required')
        cls.data = subject.TARGET.read_bytes()
        if hashlib.sha256(cls.data).hexdigest() != subject.SHA:
            raise ValueError('wrong capture')
        cls.report = subject.analyze(cls.data)

    def mutate(self, address, raw, data=None):
        changed = bytearray(self.data if data is None else data)
        offset = subject.reader(changed)[1](address, len(raw))[0]
        changed[offset:offset + len(raw)] = raw
        return changed

    def test_two_complete_native_exports_and_retained_record(self):
        self.assertEqual(self.report, json.loads((subject.PACKET / 'records.json').read_text()))
        self.assertEqual(sum(x['bytes'] for x in self.report['owners']), 6789)
        self.assertEqual(sum(x['instructions'] for x in self.report['owners']), 1418)
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)
            subject.generate(subject.TARGET, output)
            for path in output.iterdir():
                self.assertEqual(path.read_bytes(), (subject.PACKET / path.name).read_bytes())

    def test_unsigned_maximum_boundary_permutations(self):
        p = self.report['parameters']
        self.assertEqual(p['cmov_conditions'], [0x46] * 3)
        self.assertIsNone(subject.reduce_values(p, []))
        boundaries = [0, 1, (1 << 63) - 1, 1 << 63, (1 << 64) - 1]
        for length in range(1, 5):
            for values in itertools.product(boundaries, repeat=length):
                self.assertEqual(subject.reduce_values(p, values), max(values))

    def test_real_cmov_counterfactual_selects_minimum(self):
        changed = self.data
        for address in [0x595b3a9, 0x595b3ba, 0x595b3d8]:
            changed = self.mutate(address, b'\x47', changed)
        p = subject.parameters(changed)
        self.assertEqual(subject.reduce_values(p, [1, 1 << 63, 3]), 1)
        self.assertEqual(subject.reduce_values(self.report['parameters'], [1, 1 << 63, 3]), 1 << 63)

    def test_caller_gate_assignment_and_bound_branch_operands(self):
        with self.assertRaisesRegex(ValueError, 'reduction/caller opcode changed'):
            subject.parameters(self.mutate(0x2b41eb6, b'\x23'))
        p = self.report['parameters']
        self.assertEqual((p['caller_error_tag'], p['caller_stack_store_offset'], p['caller_unsigned_condition'],
                          p['caller_unsigned_destination']), (1, 0x30, 0x82, 0x2b42d07))
        for address, raw in [(0x2b41d45, b'\x02'), (0x2b41eb7, b'\x38'),
                             (0x2b41ebc, b'\x83'), (0x2b41ebd, struct.pack('<i', 0))]:
            self.assertNotEqual(subject.parameters(self.mutate(address, raw)), p)

    def test_actual_call_binding_and_location_control(self):
        changed = self.mutate(0x2b41d3e, b'\xdf')
        self.assertNotEqual(subject.analyze(changed)['rip_bindings'], self.report['rip_bindings'])
        changed = self.mutate(0x64b6838 + 16, struct.pack('<I', 365))
        self.assertNotEqual(subject.analyze(changed)['locations'], self.report['locations'])
        changed = self.mutate(0x64e7720, struct.pack('<Q', 0x595b1a1))
        # A RELA addend is authoritative; changing the file's placeholder alone
        # must not pretend to redirect the runtime target.
        self.assertEqual(subject.analyze(changed)['rip_bindings'], self.report['rip_bindings'])
        secs, _ = subject.reader(self.data)
        section = next(s for s in secs if s['name'] == '.rela.dyn')
        changed = bytearray(self.data)
        for offset in range(section['offset'], section['offset'] + section['size'], 24):
            if struct.unpack_from('<Q', changed, offset)[0] == 0x64e7720:
                struct.pack_into('<q', changed, offset + 16, 0x595b1a1)
                break
        else:
            self.fail('measured RELA slot missing')
        with self.assertRaisesRegex(ValueError, 'selector relocation changed'):
            subject.analyze(changed)

    def test_wrong_target_fails_before_output(self):
        for data in [b'wrong', self.data[:-1], self.mutate(0x595b3a9, b'\x47')]:
            with tempfile.TemporaryDirectory() as directory:
                target = Path(directory) / 'input'
                output = Path(directory) / 'absent'
                target.write_bytes(data)
                with self.assertRaisesRegex(ValueError, 'identity mismatch'):
                    subject.generate(target, output)
                self.assertFalse(output.exists())


    def test_reduce_values_exact_candidates_and_conditions(self):
        p = self.report['parameters']
        self.assertEqual(subject.reduce_values(p, [1, 1 << 63, 3]), 1 << 63)
        self.assertIsNone(subject.reduce_values(p, []))
        for values in ([True], [1.0], ['1'], {1: 'a'}, (x for x in [1])):
            with self.assertRaises(ValueError):
                subject.reduce_values(p, values)
        for bad_p in ({'cmov_conditions': [70.0] * 3},
                      {'cmov_conditions': []}, {}, None):
            with self.assertRaises(ValueError):
                subject.reduce_values(bad_p, [1, 2])


class OutputAliasTests(unittest.TestCase):
    def test_report_name_aliased_to_target_refuses(self):
        # A report name hardlinked/symlinked to the pinned
        # target (or the target filed under a report name)
        # would be truncated by the report write. Refusal
        # lands before identity reading or any output write,
        # and the target bytes stay untouched.
        import os
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / 'hl-node'
            target.write_bytes(b'pinned-target')
            for kind in ('hardlink', 'symlink'):
                output = root / ('out-' + kind)
                output.mkdir()
                if kind == 'hardlink':
                    os.link(target, output / 'records.json')
                else:
                    os.symlink(target, output / 'records.json')
                with self.assertRaisesRegex(
                        ValueError, 'overwrite the pinned target'):
                    subject.generate(target, output)
                self.assertEqual(target.read_bytes(),
                                 b'pinned-target')
            plain = root / 'plain'
            subject._refuse_output_alias(
                target, plain, ('records.json',))
            self.assertFalse(plain.exists())



class ReaderAllocatedSectionTests(unittest.TestCase):
    def test_non_allocated_section_does_not_host_read(self):
        # AST-extract reader with a stubbed section table: a
        # non-allocated (exec-only) section is not loaded, so its
        # file bytes must not answer a VA read; the allocated
        # spelling of the same section still does.
        import ast as _ast
        src = (Path(__file__).resolve().parents[1] / "tools" / "startup_end_height_static.py").read_text()
        nodes = [n for n in _ast.parse(src).body
                 if isinstance(n, _ast.FunctionDef) and n.name == "reader"]
        self.assertEqual(len(nodes), 1)
        for flags, ok in [(4, False), (0, False), (6, True)]:
            ns = {"sections": lambda data, f=flags: [
                {"type": 1, "flags": f, "address": 0x1000,
                  "offset": 0, "size": 4, "name": ".text"}],
                "require": lambda c, m: (_ for _ in ()).throw(ValueError(m)) if not c else None}
            exec(compile(_ast.Module(body=nodes, type_ignores=[]), "startup_end_height_static.py", "exec"), ns)
            read = ns["reader"](b"\x01\x02\x03\x04")[1]
            if ok:
                self.assertEqual(read(0x1000, 2)[1], b"\x01\x02")
            else:
                with self.assertRaises(ValueError):
                    read(0x1000, 2)


if __name__ == '__main__':
    unittest.main()
