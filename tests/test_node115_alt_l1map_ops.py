"""Check the rebuilt map removal, copy and drop code, its constants and the registry rows that use it."""
import importlib.util
import json
from pathlib import Path
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT/'research/work-items/RE-001-node115-alt-l1map-ops'
sys.path.insert(0, str(ROOT/'tools'))
from byte_progress import load_registry  # noqa: E402
spec = importlib.util.spec_from_file_location('l1map_ops', PACKET/'rebuild.py')
packet = importlib.util.module_from_spec(spec)
spec.loader.exec_module(packet)


class L1MapOperations(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = json.loads((PACKET/'records.json').read_bytes())
        cls.code = (PACKET/'bodies.bin').read_bytes()
        cls.target = packet.insert.Target()

    def source(self, record):
        row = self.report['functions'][record['function']]
        code = self.code[row['source_offset']:row['source_offset']+row['length']]
        return code, row['relocations'], bytes.fromhex(row['exception_table'])

    def test_replay_reproduces_the_packet(self):
        report, code = packet.run()
        self.assertEqual(report, self.report)
        self.assertEqual(code, self.code)
        self.assertEqual(report['totals'], dict(functions=68, windows=298, bytes=103342, relocation_fields=1671))

    def test_one_changed_byte_or_table_is_rejected(self):
        for record in self.report['records'][::20]:
            code, rows, table = self.source(record)
            masked = {i for r in rows for i in range(r['offset'], r['offset']+4)}
            at = max(i for i in range(len(code)) if i not in masked)
            changed = code[:at]+bytes([code[at] ^ 1])+code[at+1:]
            packet.compare(self.target, record['start'], code, rows, table)
            with self.assertRaisesRegex(ValueError, 'outside its relocation fields'):
                packet.compare(self.target, record['start'], changed, rows, table)
            with self.assertRaisesRegex(ValueError, 'exception table'):
                packet.compare(self.target, record['start'], code, rows, table[:-1]+b'\x7e' if table else b'\x7e')

    def test_constants_are_compared_with_the_node(self):
        checked = set()
        for record in self.report['records']:
            code, rows, table = self.source(record)
            for i, row in enumerate(rows):
                kind = next(iter(row.get('constant', ())), None)
                if kind is None or (kind, 'changed') in checked:
                    continue
                other = dict(row['constant'])
                if kind == 'bytes':
                    other['bytes'] = f"{int(other['bytes'][:2], 16) ^ 1:02x}{other['bytes'][2:]}"
                elif other['path'] == 'src/l1_map.rs':
                    continue
                else:
                    other['line'] += 1
                changed = [*rows[:i], {**row, 'constant': other}, *rows[i+1:]]
                with self.assertRaises(ValueError):
                    packet.compare(self.target, record['start'], code, changed, table)
                checked.add((kind, 'changed'))
        self.assertEqual(checked, {('bytes', 'changed'), ('path', 'changed')})

    def same_function(self, first, second):
        """Equal bodies, except for fields that reach one address, or again two copies of one function."""
        if first not in self.target.fdes or second not in self.target.fdes:
            return False
        a, b = self.target.body(first), self.target.body(second)
        if len(a) != len(b):
            return False
        covered = -1
        for i in (i for i in range(len(a)) if a[i] != b[i]):
            if i <= covered:
                continue
            for o in range(max(0, i-3), min(i, len(a)-4)+1):
                x, y = (base+o+4+struct.unpack_from('<i', body, o)[0] for base, body in ((first, a), (second, b)))
                if x == y or a[o-1] == b[o-1] == 0xe8 and self.same_function(x, y):
                    covered = o+3
                    break
            else:
                return False
        return True

    def test_numbered_copies_are_one_function_in_the_node(self):
        """A `#2` label allows a second destination only if the node has the same body at both."""
        found = []
        for record in self.report['records']:
            code, rows, table = self.source(record)
            at = {r['symbol']: int(o['destination'], 16) for r, o in zip(rows, record['operands'], strict=True)
                  if 'destination' in o}
            for name in [n for n in at if '#' in n]:
                first, second = at[name.split('#')[0]], at[name]
                self.assertNotEqual(first, second)
                self.assertTrue(self.same_function(first, second), (hex(first), hex(second)))
                found.append(record['start'])
                merged = [{**r, 'symbol': r['symbol'].split('#')[0]} for r in rows]
                with self.assertRaisesRegex(ValueError, 'one symbol to two places'):
                    packet.compare(self.target, record['start'], code, merged, table)
        self.assertFalse(self.same_function(0x521a4f0, 0x5225e10))
        self.assertEqual(sorted(found), [0x3709ea0, 0x521a4f0, 0x5225e10, 0x5226870, 0x522afe0])

    def test_windows_do_not_overlap(self):
        ends = [(r['start'], r['end']) for r in self.report['records']]
        self.assertTrue(all(a[1] <= b[0] for a, b in zip(ends, ends[1:])))

    def test_registry_rows_use_the_packet(self):
        rows = {w['start']: w for w in load_registry(ROOT)['windows'] if w['target'] == 'node115'}
        for i, record in enumerate(self.report['records']):
            row = rows[record['start']]
            self.assertEqual(row['end'], record['end'])
            if row['source']['path'].startswith(str(PACKET.relative_to(ROOT))):
                pointer = row['relocations'] and row['relocations']['pointer']
                self.assertEqual(pointer, ['records', i, 'relocations'] if record['relocations'] else None)
                self.assertEqual(row['source']['offset'], record['source_offset'])


if __name__ == '__main__':
    unittest.main()
