import hashlib
import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from subtrait_groups import (FAMILY, IO_TYPE_ID, KEY_EXCEPTIONS,
                             PACKET, SHA256, SIZE, TARGET, analyze,
                             relocations)


def payload(path):
    return json.loads(Path(path).read_text())


class SubtraitGroupsTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not TARGET.exists() or TARGET.stat().st_size != SIZE:
            raise unittest.SkipTest('pinned node115 target is not '
                                    'materialised')
        cls.data = TARGET.read_bytes()
        if hashlib.sha256(cls.data).hexdigest() != SHA256:
            raise unittest.SkipTest('target digest is not the '
                                    'pinned node115 distribution')
        cls.retained = payload(PACKET / 'records.json')
        cls.payload = analyze(cls.data)

    def test_retained_records_match_binary(self):
        self.assertEqual(self.retained, self.payload)

    def test_family_has_eight_members(self):
        members = {m['vtable']: m for m in self.payload['members']}
        self.assertEqual(sorted(members),
                         sorted(hex(b) for b in FAMILY))
        counts = {b: m['groups_count'] for b, m in members.items()}
        self.assertEqual(counts,
                         {hex(b): k for b, k in FAMILY.items()})
        self.assertEqual(sum(counts.values()), 46)

    def test_every_group_probes_the_same_field(self):
        for m in self.payload['members']:
            for g in m['groups']:
                self.assertEqual(g['accessor']['field_offset'],
                                 '0x38')
                self.assertEqual(g['keyed_lookup']['field_offset'],
                                 '0x38')
                self.assertEqual(g['accessor']['body_bytes'], 12)
                self.assertEqual(g['pair_return']['body_bytes'], 11)
                self.assertEqual(g['keyed_lookup']['body_bytes'],
                                 33)
                self.assertEqual(g['zero_slot4']['body_bytes'], 3)

    def test_one_self_group_and_io_groups(self):
        for m in self.payload['members']:
            g = m['groups'][m['self_group_index']]
            self.assertTrue(g['pair_return']['is_self_vtable'])
            self.assertEqual(g['pair_return']['returns_type_id'],
                             m['type_id_const'])
        io_counts = {m['vtable']: len(m['io_group_indices'])
                     for m in self.payload['members']}
        for base in ('0x63fa140', '0x6444b60', '0x64845c0',
                     '0x6494f80', '0x6496a80', '0x649e3f0'):
            self.assertEqual(io_counts[base], 1)
        self.assertEqual(io_counts['0x6408b48'], 0)
        self.assertEqual(io_counts['0x640a448'], 0)

    def test_slot3_and_own58_sizes_follow_pair_types(self):
        for m in self.payload['members']:
            first = m['groups'][0]
            self.assertEqual(
                m['own_method_0x58']['dealloc_size'],
                first['pair_return']['returns_size'])
            for g in m['groups']:
                self.assertEqual(
                    g['drop_shim_slot3']['dealloc_size'],
                    g['pair_return']['returns_size'])

    def test_slot5_rule_has_no_exceptions(self):
        rule = self.payload['slot5_rule']
        self.assertEqual(rule['checked'], 38)
        self.assertEqual(rule['conforming'], 38)
        self.assertEqual(rule['exceptions'], [])

    def test_keys_are_type_ids_except_two_shared_roles(self):
        roles = {r['key']: r for r in self.payload['roles']}
        self.assertEqual(len(roles), 20)
        for key, role in roles.items():
            if key in KEY_EXCEPTIONS:
                self.assertEqual(role['key_va'],
                                 KEY_EXCEPTIONS[key])
                self.assertNotEqual(key,
                                    role['accessor_type_id'])
            else:
                self.assertEqual(key, role['accessor_type_id'])
        io = [r for r in roles.values()
              if r['accessor_type_id'] == IO_TYPE_ID]
        self.assertEqual(len(io), 1)
        self.assertEqual(io[0]['key'], IO_TYPE_ID)

    def test_boundary_is_recorded(self):
        boundary = ' '.join(self.payload['boundary'])
        self.assertIn('source-level name is not in the binary',
                      boundary)
        self.assertIn('boundary cell', boundary)
        for m in self.payload['members']:
            self.assertIsNone(
                m['groups'][-1]['drop_shim_slot5'])



import ast as _ast
from pathlib import Path as _Path
import struct as _struct
import unittest as _ut


class _B(bytes):
    pass


def _load_read():
    # Extract read by AST with its section lookup stubbed: importing
    # the verifier may run it against the materialised hl-node artifact.
    src = (_Path(__file__).resolve().parents[1] / "tools" / "subtrait_groups.py").read_text()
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
    exec(compile(_ast.Module(body=nodes, type_ignores=[]), "subtrait_groups.py", "exec"), ns)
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



class RelocationsSectionTests(unittest.TestCase):
    def _elf(self, rela, sec_type=4):
        import struct
        shstr = b"\x00.rela.dyn\x00.shstrtab\x00"
        rela_off = 64
        shstr_off = rela_off + len(rela)
        shoff = shstr_off + len(shstr)
        ehdr = bytearray(64)
        ehdr[:6] = b"\x7fELF\x02\x01"
        struct.pack_into("<Q", ehdr, 40, shoff)
        struct.pack_into("<HHH", ehdr, 58, 64, 3, 2)
        def sh(name, typ, flags, addr, off, size):
            return struct.pack("<IIQQQQIIQQ", name, typ, flags,
                               addr, off, size, 0, 0, 8, 0)
        return (bytes(ehdr) + rela + shstr
                + sh(0, 0, 0, 0, 0, 0)
                + sh(1, sec_type, 2, 0x1000, rela_off, len(rela))
                + sh(11, 3, 0, 0, shstr_off, len(shstr)))

    def test_well_formed_rela_read(self):
        import struct
        data = self._elf(struct.pack("<QQq", 0x2000, 8, 0x3000))
        self.assertEqual(relocations(data),
                         {0x2000: {"type": 8, "addend": 0x3000}})

    def test_nobits_rela_dyn_refused(self):
        # SHT_NOBITS occupies no file bytes: the bytes at its
        # offset are not relocations and must not be read as any.
        import struct
        data = self._elf(struct.pack("<QQq", 0x2000, 8, 0x3000),
                         sec_type=8)
        with self.assertRaises(ValueError):
            relocations(data)

    def test_truncated_rela_entry_refused_cleanly(self):
        import struct
        data = self._elf(struct.pack("<QQq", 0x2000, 8, 0x3000) + b"\x00")
        with self.assertRaises(ValueError):
            relocations(data)

    def test_duplicate_relocation_slot_refused(self):
        import struct
        data = self._elf(struct.pack("<QQq", 0x2000, 8, 0x3000)
                         + struct.pack("<QQq", 0x2000, 8, 0x4000))
        with self.assertRaises(ValueError):
            relocations(data)


if __name__ == '__main__':
    unittest.main()
