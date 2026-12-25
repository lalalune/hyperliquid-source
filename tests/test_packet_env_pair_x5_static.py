#!/usr/bin/env python3
"""Tests for the X5 closure environment pair source packet."""

import importlib.util
import struct
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TOOL = ROOT / 'tools' / 'packet_env_pair_x5_static.py'
spec = importlib.util.spec_from_file_location('packet_env_pair_x5_static',
                                              TOOL)
subject = importlib.util.module_from_spec(spec)
spec.loader.exec_module(subject)

MATERIALISED = (
    subject.TARGET.exists()
    and subject.TARGET.stat().st_size == subject.EXPECTED_SIZE
    and subject.identity(subject.TARGET.read_bytes())['sha256']
    == subject.EXPECTED_SHA256)


@unittest.skipUnless(MATERIALISED, 'node 115 artifact not materialised')
class PacketEnvPairX5StaticTest(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.data = subject.TARGET.read_bytes()
        cls.payload = subject.load_records()

    def test_records_match_artifact(self):
        records = subject.build_records(self.data)
        self.assertEqual(subject.canonical(records),
                         subject.canonical(self.payload))

    def test_owner_spot_pins(self):
        owners = self.payload['owners']
        self.assertEqual(set(owners), {
            'schedule_caller_x5', 'adapter2_x5', 'adapter1_x5'})
        spot = {
            'schedule_caller_x5': (
                '0x5cf5100', '0x5cf55d7', 1239,
                '3ede3e0de6239df2546301485ff8664996a025ed907a'
                '977b2d99c6cdc054fcd8'),
            'adapter2_x5': (
                '0x5cdce30', '0x5cdd008', 472,
                '589a3b16f5013ff43e75ab39cfb136540820fcd1cc3'
                'a3ff7af6dac07763b5f12'),
            'adapter1_x5': (
                '0x5cdd010', '0x5cdd032', 34,
                '08279dcddc059d212fc800281ca155be9aa0a56c7c7'
                'a8618a47925b2d227833d'),
        }
        for role, (start, end, size, digest) in spot.items():
            self.assertEqual(owners[role]['start'], start)
            self.assertEqual(owners[role]['end'], end)
            self.assertEqual(owners[role]['bytes'], size)
            self.assertEqual(owners[role]['sha256'], digest)
        self.assertFalse(self.payload['captured_code_executed'])

    def test_slots(self):
        slots = self.payload['slots']
        self.assertEqual(slots['caller_table_slot']['slot'], '0x64e7718')
        self.assertEqual(slots['caller_table_slot']['target'], '0x5cf5100')
        self.assertEqual(slots['x5_adapter1_slot']['target'], '0x5cdd010')
        self.assertEqual(slots['x5_adapter2_slot']['target'], '0x5cdce30')

    def test_reference_audit(self):
        audit = self.payload['reference_audit']
        spawn = audit['spawn_x5']
        self.assertEqual(spawn['direct_branches'],
                         [{'kind': 'call', 'site': '0x5cf5347'}])
        self.assertEqual(spawn['reloc_addend_slots'], [])
        self.assertEqual(spawn['stored_copies_writable'], [])
        caller = audit['schedule_caller_x5']
        self.assertEqual(caller['direct_branches'], [])
        self.assertEqual(caller['reloc_addend_slots'], ['0x64e7718'])
        self.assertEqual(caller['stored_copies_writable'], [])

    def test_pair_provenance(self):
        answer = self.payload['answer']
        prov = {p['closure_offset']: p
                for p in answer['pair_provenance']}
        self.assertEqual(set(prov), {'0x28', '0x30', '0x38', '0x40'})
        self.assertEqual(prov['0x28']['arg_struct_offset'], '0x00')
        self.assertEqual(prov['0x28']['store_site'], '0x5cf530b')
        self.assertEqual(prov['0x30']['arg_struct_offset'], '0x08')
        self.assertEqual(prov['0x30']['store_site'], '0x5cf5310')
        self.assertEqual(prov['0x38']['arg_struct_offset'], '0x10')
        self.assertEqual(prov['0x38']['store_site'], '0x5cf531f')
        self.assertEqual(prov['0x40']['arg_struct_offset'], '0x18')
        self.assertEqual(prov['0x40']['store_site'], '0x5cf531a')
        self.assertIn('neither pair word is a static address',
                      answer['static_vtable'])

    def test_mutation_of_call_site_is_rejected(self):
        data = bytearray(self.data)
        off, _ = subject.read(0x5cf5347, bytes(data), 5)
        data[off + 1] ^= 0x01
        with self.assertRaises(ValueError):
            subject.check_pins(bytes(data))

    def test_mutation_of_pair_clone_is_rejected(self):
        # lock xadd [rbp],r9 -- the strong-count clone of the pair word.
        data = bytearray(self.data)
        off, _ = subject.read(0x5cf52e9, bytes(data), 6)
        data[off] ^= 0x01
        with self.assertRaises(ValueError):
            subject.check_pins(bytes(data))

    def test_mutation_of_pair_store_disp_is_rejected(self):
        # mov [rsp+0x28],rbp -- the +0x08 argument store displacement.
        data = bytearray(self.data)
        off, _ = subject.read(0x5cf5310, bytes(data), 5)
        data[off + 4] ^= 0x01
        with self.assertRaises(ValueError):
            subject.check_pins(bytes(data))

    def test_mutation_of_adapter2_table_disp_is_rejected(self):
        # mov rdi,[rcx+rax+0x1f8] -- the bool-indexed table load.
        data = bytearray(self.data)
        off, _ = subject.read(0x5cdcef2, bytes(data), 8)
        data[off + 5] ^= 0x01
        with self.assertRaises(ValueError):
            subject.check_pins(bytes(data))

    def test_mutation_of_owner_body_is_rejected(self):
        data = bytearray(self.data)
        off, _ = subject.read(0x5cdd010, bytes(data), 16)
        data[off] ^= 0x01
        mutated = subject.owners(bytes(data))
        self.assertNotEqual(mutated['adapter1_x5']['sha256'],
                            self.payload['owners']['adapter1_x5']
                            ['sha256'])

    def test_mutation_of_caller_slot_is_rejected(self):
        data = bytearray(self.data)
        blob = bytes(data)
        sec = subject.sections(blob)['.rela.dyn']
        target = None
        for p in range(sec['offset'], sec['offset'] + sec['size'], 24):
            r_offset = struct.unpack_from('<Q', blob, p)[0]
            if r_offset == 0x64e7718:
                target = p + 16  # r_addend field
                break
        self.assertIsNotNone(target)
        data[target] ^= 0x01
        mutated = subject.slot_targets(bytes(data))
        self.assertNotEqual(mutated['caller_table_slot']['target'],
                            '0x5cf5100')



import ast as _ast
from pathlib import Path as _Path
import hashlib as _hashlib
import struct as _struct
import unittest as _ut


class _B(bytes):
    pass


class _I(int):
    pass


def _elf():
    data = bytearray(64 + 64 + 16)
    data[:6] = b"\x7fELF\x02\x01"
    _struct.pack_into("<Q", data, 40, 64)
    _struct.pack_into("<HHH", data, 58, 64, 1, 0)
    _struct.pack_into("<IIQQQQ", data, 64, 1, 3, 0, 0, 128, 11)
    data[128:139] = b"\x00.shstrtab\x00"
    return bytes(data)


def _load_helpers():
    # Extract the helpers by AST with the load-segment lookup stubbed:
    # importing the verifier may run it against the materialised
    # hl-node artifact.
    src = (_Path(__file__).resolve().parents[1] / "tools" / "packet_env_pair_x5_static.py").read_text()
    tree = _ast.parse(src)
    nodes = [n for n in tree.body
             if isinstance(n, _ast.FunctionDef)
             and n.name in ("read", "sections", "hx", "parse_loads", "identity")]
    assert len(nodes) == 5
    ns = {"struct": _struct, "hashlib": _hashlib}
    exec(compile(_ast.Module(body=nodes, type_ignores=[]), "packet_env_pair_x5_static.py", "exec"), ns)
    return ns


class ReadSectionsHxExactTests(_ut.TestCase):
    def test_read_sections_hx_exact(self):
        ns = _load_helpers()
        for args in [(True, b"\x01\x02\x03\x04", 2),
                     (0, bytearray(b"\x01\x02\x03\x04"), 2),
                     (0, _B(b"\x01\x02\x03\x04"), 2),
                     (0, b"\x01\x02\x03\x04", True)]:
            with self.assertRaisesRegex(ValueError, "exact"):
                ns["read"](*args)
        img = bytearray(256)
        img[:6] = b"\x7fELF\x02\x01"
        _struct.pack_into("<Q", img, 0x20, 64)
        _struct.pack_into("<H", img, 0x36, 56)
        _struct.pack_into("<H", img, 0x38, 1)
        _struct.pack_into("<IIQQQQQQ", img, 64, 1, 5, 0, 0, 0, 256, 256, 0x1000)
        img = bytes(img)
        ns["read"](0, img, 2)
        for args in [(0x10, img, -1), (0x10, img, -0x20)]:
            with self.assertRaisesRegex(ValueError, "exact"):
                ns["read"](*args)
        self.assertEqual(ns["read"](0x10, img, 4), (0x10, img[0x10:0x14]))
        for bad in [bytearray(img), _B(img)]:
            with self.assertRaisesRegex(ValueError, "exact"):
                ns["parse_loads"](bad)
            with self.assertRaisesRegex(ValueError, "exact"):
                ns["identity"](bad)
        self.assertEqual(ns["parse_loads"](img), [(0, 0, 256)])
        self.assertEqual(ns["identity"](img)["size"], 256)
        for args in [bytearray(_elf()), _B(_elf())]:
            with self.assertRaisesRegex(ValueError, "exact"):
                ns["sections"](args)
        ns["sections"](_elf())
        for args in [True, _I(5)]:
            with self.assertRaisesRegex(ValueError, "exact"):
                ns["hx"](args)
        self.assertTrue(ns["hx"](5).endswith("5"))


class AuditTargetExactU64Tests(unittest.TestCase):
    def _elf(self):
        data = bytearray(0x300)
        data[:6] = b"\x7fELF\x02\x01"
        struct.pack_into("<Q", data, 0x20, 64)
        struct.pack_into("<Q", data, 0x28, 128)
        struct.pack_into("<H", data, 0x36, 56)
        struct.pack_into("<H", data, 0x38, 1)
        struct.pack_into("<H", data, 0x3a, 64)
        struct.pack_into("<H", data, 0x3c, 3)
        struct.pack_into("<H", data, 0x3e, 2)
        struct.pack_into("<IIQQQQQQ", data, 64,
                         1, 6, 0, 0, 0, 0x300, 0x300, 0x1000)
        shstr = b"\x00.text\x00.shstrtab\x00"
        data[320:320 + len(shstr)] = shstr
        struct.pack_into("<IIQQQQIIQQ", data, 128 + 64,
                         1, 1, 6, 0x1000, 0x200, 16, 0, 0, 16, 0)
        struct.pack_into("<IIQQQQIIQQ", data, 128 + 128,
                         7, 3, 0, 0, 320, len(shstr), 0, 0, 1, 0)
        data[0x200] = 0xe8
        struct.pack_into("<i", data, 0x201, 0x2000 - 0x1005)
        struct.pack_into("<Q", data, 0x250, 0x1122334455667788)
        struct.pack_into("<Q", data, 0x258, 1)
        return bytes(data)

    def test_branch_and_stored_targets_require_exact_u64(self):
        data = self._elf()
        self.assertEqual(subject.direct_branch_hits(data, 0x2000),
                         [{'site': '0x1000', 'kind': 'call'}])
        self.assertEqual(
            subject.stored_copies(data, 0x1122334455667788),
            ['0x250'])
        for bad in (True, _I(0x2000), '0x2000', -1, 1 << 64, 1.0):
            with self.assertRaisesRegex(ValueError, 'exact u64'):
                subject.direct_branch_hits(data, bad)
        for bad in (True, _I(0x1122334455667788), 'x', -1,
                    1 << 64, 1.0):
            with self.assertRaisesRegex(ValueError, 'exact u64'):
                subject.stored_copies(data, bad)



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
            'packet_env_pair_x5_static_alias_subject',
            root_dir / 'tools' / 'packet_env_pair_x5_static.py')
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
                    subject._refuse_output_alias(
                        binary, output, ('records.json',))
                self.assertEqual(binary.read_bytes(),
                                 b'pinned-binary')
            plain = root / 'plain'
            subject._refuse_output_alias(
                binary, plain, ('records.json',))
            self.assertFalse(plain.exists())


if __name__ == '__main__':
    unittest.main()
