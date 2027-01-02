"""Target-bound node115 entry (_start) and Rust main handoff, with byte counterfactuals."""
import hashlib
import json
from pathlib import Path
import struct
import sys
import tempfile
import unittest
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import entry_start_static as subject
from elf_index import sections


class EntryStartTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not subject.TARGET.is_file() or subject.TARGET.stat().st_size != subject.SIZE:
            raise unittest.SkipTest('materialized node115 required')
        cls.data = subject.TARGET.read_bytes()
        if hashlib.sha256(cls.data).hexdigest() != subject.SHA:
            raise ValueError('wrong capture')
        cls.secs = sections(cls.data)
        cls.report = subject.analyze(cls.data)

    def offset(self, va):
        s = next(s for s in self.secs if s['type'] != 8 and s['address'] <= va < s['address'] + s['size'])
        return s['offset'] + va - s['address']

    def mutate(self, va, value=None):
        b = bytearray(self.data)
        o = self.offset(va)
        b[o] = b[o] ^ 1 if value is None else value
        return b

    def test_full_native_regeneration_and_retained_records(self):
        self.assertEqual(self.report, json.loads((subject.PACKET / 'records.json').read_text()))
        self.assertEqual(sum(x['bytes'] for x in self.report['owners']), 77)
        self.assertEqual(self.report['entry_va'], '0x1419300')
        for owner in self.report['owners']:
            self.assertTrue(owner['has_fde'])
        with tempfile.TemporaryDirectory() as directory:
            out = Path(directory)
            subject.generate(subject.TARGET, out)
            for p in sorted(out.iterdir()):
                self.assertEqual(p.read_bytes(), (subject.PACKET / p.name).read_bytes(), p.name)

    def test_resolved_handoff_targets_and_argument_map(self):
        h = self.report['start_handoff']
        self.assertEqual(h['callee'], '__libc_start_main@GLIBC_2.34')
        self.assertEqual(h['relocation'], 'R_X86_64_GLOB_DAT')
        self.assertEqual(h['arguments']['rdi_main'], '0x2cef8f0')
        m = self.report['main_shim']
        self.assertEqual(m['callee'], 'std::rt::lang_start_internal')
        self.assertEqual(m['relocation'], 'R_X86_64_RELATIVE')
        self.assertEqual((m['callee_body'], m['arguments']['main_dyn_fn_data'],
                          m['arguments']['main_dyn_fn_vtable']),
                         ('0x5c99970', '0x2cd8370', '0x6440b48'))
        # The displacement decode is reproduced independently of the record.
        self.assertEqual(subject.rip_target(self.data, 0x1419318, 3), 0x2cef8f0)
        self.assertEqual(subject.rip_target(self.data, 0x141931f, 2), 0x64df458)
        self.assertEqual(subject.rip_target(self.data, 0x2cef90f, 2), 0x64e6c30)
        # A relocation row names the disp32 field itself, not the opcode.
        self.assertEqual(subject.rip_target(self.data, 0x1419318 + 3, 0), 0x2cef8f0)

    def test_real_opcode_and_rip_displacement_counterfactuals(self):
        # One flipped opcode byte in either function is rejected.
        for site, _ in subject.START_ANCHORS + subject.MAIN_ANCHORS:
            with self.assertRaisesRegex(ValueError, 'opcode changed'):
                subject.analyze(bytes(self.mutate(site)))
        # A flipped displacement byte retargets the resolved call/lea and is rejected.
        for site, opcode_len, pattern in [(0x1419318, 3, '_start RIP target'),
                                          (0x141931f, 2, '_start RIP target'),
                                          (0x2cef8f7, 3, 'main RIP target'),
                                          (0x2cef902, 3, 'main RIP target'),
                                          (0x2cef90f, 2, 'main RIP target')]:
            with self.assertRaisesRegex(ValueError, pattern):
                subject.analyze(bytes(self.mutate(site + opcode_len)))
    def test_body_digest_pins_bytes_outside_opcode_anchors(self):
        # The recorded per-function sha256 covers bytes the opcode/RIP checks skip
        # (e.g. unanalyzed operand bytes). Patch START_RIP so the RIP gate passes
        # and the body-digest gate is the one that rejects the altered disp byte.
        changed = self.mutate(0x141931b)  # first displacement byte of lea rdi
        retargeted = subject.rip_target(bytes(changed), 0x1419318, 3)
        saved = subject.START_RIP[0x1419318]
        subject.START_RIP[0x1419318] = ('main', retargeted)
        try:
            with self.assertRaisesRegex(ValueError, 'instruction bytes changed'):
                subject.analyze(bytes(changed))
        finally:
            subject.START_RIP[0x1419318] = saved

    def test_entry_point_and_relocation_controls(self):
        # A changed ELF e_entry no longer names _start.
        bad = bytearray(self.data)
        struct.pack_into('<Q', bad, 24, subject.START[0] + 1)
        with self.assertRaisesRegex(ValueError, 'e_entry is not'):
            subject.analyze(bad)
        # Relocation slots for the two callees must keep type, symbol and addend.
        sec = next(s for s in self.secs if s['name'] == '.rela.dyn')
        offsets = {struct.unpack_from('<Q', self.data, p)[0]: p
                   for p in range(sec['offset'], sec['offset'] + sec['size'], 24)}
        changed = bytearray(self.data)
        changed[offsets[subject.LIBC_SLOT] + 8] ^= 1  # perturb r_info (type/symbol)
        with self.assertRaisesRegex(ValueError, 'libc_start_main'):
            subject.analyze(bytes(changed))
        changed = bytearray(self.data)
        changed[offsets[subject.LANG_SLOT] + 16] ^= 1  # perturb RELATIVE addend
        with self.assertRaisesRegex(ValueError, 'lang_start_internal relocation changed'):
            subject.analyze(bytes(changed))

    def test_public_identity_gate_precedes_outputs(self):
        with tempfile.TemporaryDirectory() as directory:
            p = Path(directory) / 'bad'
            out = Path(directory) / 'out'
            p.write_bytes(self.mutate(0x1419300))
            for path in [p, subject.ROOT / 'artifacts/visor/captured/hl-visor']:
                with self.assertRaisesRegex(ValueError, 'pinned node115'):
                    subject.generate(path, out)
            p.write_bytes(self.data[:4096])
            with self.assertRaisesRegex(ValueError, 'pinned node115'):
                subject.generate(p, out)
            self.assertFalse(out.exists())


class ExactNativeTypeTests(unittest.TestCase):
    """Exact qword/dword gates, exercised without the materialized binary."""

    def setUp(self):
        data = bytearray(0x200)
        data[0:4] = bytes.fromhex('f30f1efa')
        struct.pack_into('<I', data, 0x100 + 24, 1)
        data[0x180:0x185] = b'\0abc\0'
        # The section header of .dynsym (index 1) links to .dynstr (index 2).
        struct.pack_into('<Q', data, 40, 0x190)
        struct.pack_into('<H', data, 58, 16)
        struct.pack_into('<I', data, 0x190 + 16 + 40, 2)
        self.data = bytes(data)
        self.saved = subject.sections
        subject.sections = lambda d: [
            {'name': '.text', 'type': 1, 'address': 0x1000, 'size': 0x100, 'offset': 0},
            {'name': '.dynsym', 'type': 11, 'address': 0, 'size': 48, 'offset': 0x100},
            {'name': '.dynstr', 'type': 3, 'address': 0, 'size': 16, 'offset': 0x180},
        ]

    def tearDown(self):
        subject.sections = self.saved

    def test_genuine_values_still_pass(self):
        self.assertEqual(subject.read(self.data, 0x1000, 4)[1],
                         bytes.fromhex('f30f1efa'))
        self.assertEqual(subject.dynsym_name(self.data, 1), 'abc')
        subject.anchors_ok(self.data, [(0x1000, 'f30f1efa')])

    def test_bool_subclass_negative_and_wrapping_values_rejected(self):
        class IntSub(int):
            pass

        class StrSub(str):
            pass

        bad_calls = [
            lambda: subject.read(self.data, 0x1000, -1),
            lambda: subject.read(self.data, 0x1000, True),
            lambda: subject.read(self.data, IntSub(0x1000), 4),
            lambda: subject.read(self.data, (1 << 64) - 2, 4),
            lambda: subject.read(memoryview(self.data), 0x1000, 4),
            lambda: subject.rip_target(self.data, 0x1000, True),
            lambda: subject.rip_target(self.data, 0x1000, 3.0),
            lambda: subject.rip_target(self.data, 0x1000, 16),
            lambda: subject.rip_target(self.data, 0x1000, -1),
            lambda: subject.rip_target(self.data, 0x1000, False),
            lambda: subject.dynsym_name(self.data, True),
            lambda: subject.dynsym_name(self.data, -1),
            lambda: subject.dynsym_name(self.data, 99),
            lambda: subject.dynsym_name(self.data, 1 << 32),
            lambda: subject.anchors_ok(self.data, [(IntSub(0x1000), 'f30f1efa')]),
            lambda: subject.anchors_ok(self.data, [(0x1000, 'f3 0f 1e fa')]),
            lambda: subject.anchors_ok(self.data, [(0x1000, StrSub('f30f1efa'))]),
        ]
        for call in bad_calls:
            with self.assertRaises(ValueError):
                call()



class OutputAliasTests(unittest.TestCase):
    def test_report_name_aliased_to_binary_refuses(self):
        # A report name hardlinked/symlinked to the pinned
        # binary (or the binary filed under a report name)
        # would be truncated by the report write. Refusal
        # lands before identity reading or any output write,
        # and the binary bytes stay untouched.
        import importlib
        import os
        subject = importlib.import_module('entry_start_static')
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
