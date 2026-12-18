"""RE-002-node115-data-objects: the committed partition and comparisons still describe node #115."""
import json
from pathlib import Path
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-002-node115-data-objects'
MODULES = ('scan', 'objects', 'partition', 'compare', 'verify', 'relabel')
saved_path, saved_modules = list(sys.path), {name: sys.modules.pop(name, None) for name in MODULES}
sys.path.insert(0, str(PACKET))
try:
    import compare
    import partition
    import relabel
    import scan
    import verify
finally:
    # these plain module names must not leak into other packets' tests
    sys.path[:] = saved_path
    for name in MODULES:
        sys.modules.pop(name, None)
        if saved_modules[name] is not None:
            sys.modules[name] = saved_modules[name]


class DataObjects(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.results = json.loads((PACKET / 'results.json').read_text())
        cls.node = scan.Node()
        cls.rel = cls.node.relocations()
        cls.slots = sorted(cls.rel)
        cls.rows = list(verify.equal_ranges())

    def test_equal_ranges(self):
        self.assertEqual(len(self.rows), self.results['equal_ranges'])
        self.assertEqual(verify.digest(self.node, self.rel, self.slots, self.rows), self.results['equal_ranges_sha256'])
        self.assertEqual(verify.stray_pointers(self.node, self.rel, self.slots, self.rows), 0)

    def test_changed_byte_is_seen(self):
        tables = next(r for r in self.rows if r[3] and r[1] >= 16)
        plain = next(r for r in self.rows if not r[3] and r[1] >= 16 and self.node.section(r[0]) == '.rodata')
        for va, size, source, base in (tables, plain):
            rows = [(va, size, source, base)]
            good = verify.digest(self.node, self.rel, self.slots, rows)
            changed = scan.Node(check=False)
            section = changed.by[changed.section(va)]
            data = bytearray(changed.data)
            data[section['offset'] + va - section['address'] + size - 1] ^= 1
            changed.data = bytes(data)
            self.assertNotEqual(good, verify.digest(changed, self.rel, self.slots, rows))

    def test_changed_pointer_is_seen(self):
        slot = next(s for va, size, _, _ in self.rows if self.node.section(va) == '.data.rel.ro'
                    for s in range(va, va + size, 8) if s in self.rel and self.node.section(self.rel[s][2]) == '.text')
        changed = dict(self.rel)
        kind, name, value = changed[slot]
        changed[slot] = (kind, name, value + 1)
        self.assertGreater(verify.stray_pointers(self.node, changed, self.slots, self.rows), 0)

    def test_kinds_fill_the_sections(self):
        for name, row in self.results['sections'].items():
            self.assertEqual(row['bytes'], self.node.by[name]['size'])
            self.assertEqual(sum(k['bytes'] for k in row['kinds'].values()) + row['no_rule_bytes'], row['bytes'])
            self.assertEqual(sum(k.get('equal', 0) for k in row['kinds'].values()), row['equal'])
        check = self.results['boundary_check']
        self.assertEqual(check['.rodata jump table: bytes'], check['.rodata jump table: bytes found by the target-only rule'])
        self.assertEqual(check['.rodata jump table: found past the compiled end'], 0)

    def test_record_rules(self):
        empty = {'refs': [], 'tables': [], 'funcs': []}
        part = partition.Partition(self.node, empty)
        end = part.spans['.data.rel.ro'][1]
        location = 0x6411208      # aws_name.rs:213:29, RE-015-node115-constants-cgu-data-identity
        self.assertEqual(part.location(location, end), 24)
        self.assertEqual(part.location(location + 8, end), 0)
        self.assertEqual(part.location(location, location + 16), 0)
        self.assertEqual(part.rust_vtable(0x6411298, 0x6411298 + 32), 32)     # dyn Debug of io::Error
        self.assertEqual(part.rust_vtable(location, end), 0)
        self.assertEqual(part.slices(0x6410ce8, 0x64111d8), 79 * 16)          # AwsName spellings

    def test_relabel_evidence(self):
        functions, rows = dict(self.node.functions()), list(relabel.rows())
        self.assertEqual(len(rows), 165)
        for row in rows:
            self.assertTrue(relabel.check(self.node, row, functions, self.node.data), row['window'])
        debug = next(r for r in rows if r['kind'] == 'debug' and r['right'] == 'TryFromIntError')
        self.assertFalse(relabel.check(self.node, dict(debug, right='TryFromIntErrors'), functions, self.node.data))
        self.assertFalse(relabel.check(self.node, dict(debug, wrong='TryFromIntError'), functions, self.node.data))
        serde = next(r for r in rows if r['kind'] == 'serde')
        self.assertFalse(relabel.check(self.node, dict(serde, wrong=serde['right']), functions, self.node.data))

    def test_masks(self):
        body = bytes(range(1, 17))
        ranges = compare.spans([(4, 2, 0, 0), (10, 41, 0, 0)], 0, 16)
        self.assertEqual(ranges, ((4, 8), (8, 14)))
        self.assertEqual(compare.masked(body, ranges), body[:4] + bytes(10) + body[14:])
        self.assertEqual(compare.masked(body, ()), body)


if __name__ == '__main__':
    unittest.main()
