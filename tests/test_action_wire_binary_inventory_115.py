"""The action-wire function list of node #115 that is decided from the binary (issue #3912)."""
import csv
import hashlib
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-010-node115-action-wire-binary-inventory'
TARGET = ROOT / 'artifacts/node/115/hl-node'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
EQUAL = ('raw-equal', 'equal-outside-fields')


def rows(name):
    with (PACKET / name).open() as f:
        return list(csv.DictReader(f, delimiter='\t', quoting=csv.QUOTE_NONE))


def problems(table, summary, match):
    """What is inconsistent; empty for the committed files."""
    out, last = [], 0
    for r in table:
        a, b = int(r['start'], 16), int(r['end'], 16)
        if a < last or b - a != int(r['bytes']):
            out.append('extent ' + r['start'])
        last = b
        if not r['evidence'] or not r['decision']:
            out.append('no evidence ' + r['start'])
        if r['decision'] == 'action-wire' and r['counted'] != 'yes':
            out.append('decision ' + r['start'])
        if r['registered_owner'] == 'action-wire' and not r['registered_dependency'] and r['counted'] != 'yes':
            out.append('left out ' + r['start'])
        if r['decision'] == 'undecided' and not r['would_decide']:
            out.append('nothing would decide ' + r['start'])
    counted = [r for r in table if r['counted'] == 'yes']
    if summary['total_function_windows'] != {'functions': len(counted), 'bytes': sum(int(r['bytes']) for r in counted)}:
        out.append('total')
    for key, state in (('raw_equal_bodies', EQUAL[0]), ('normalized_only_bodies', EQUAL[1])):
        if summary[key] != sum(r['window'] == state for r in counted):
            out.append(key)
    if {r['start'] for r in match} != {r['start'] for r in counted if r['window'] not in EQUAL}:
        out.append('to-match')
    if [int(r['bytes']) for r in match] != sorted((int(r['bytes']) for r in match), reverse=True):
        out.append('order')
    return out


def manifest_entries(text):
    """Parse MANIFEST.sha256 lines into {name: digest}, refusing a
    duplicate name, a malformed line, or a name escaping the packet."""
    entries = {}
    for line in text.splitlines():
        if not line.strip() or line.strip().startswith("#"):
            continue
        digest, sep, name = line.partition("  ")
        if not sep or len(digest) != 64 or not name:
            raise ValueError(f"malformed MANIFEST line: {line!r}")
        if name.startswith("/") or ".." in name.split("/"):
            raise ValueError(f"MANIFEST name escapes the packet: {name!r}")
        if name in entries:
            raise ValueError(f"duplicate MANIFEST entry: {name!r}")
        entries[name] = digest
    return entries


class ActionWireBinaryInventory(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.table, cls.match = rows('action-wire.tsv'), rows('to-match.tsv')
        cls.summary = json.loads((PACKET / 'summary.json').read_text())

    def test_files_agree(self):
        self.assertEqual(problems(self.table, self.summary, self.match), [])

    def test_corruption_is_noticed(self):
        first = next(i for i, r in enumerate(self.table) if r['counted'] == 'yes' and r['window'] == 'raw-equal')
        for change in ({'bytes': '1'}, {'counted': 'no'}, {'window': 'none'}, {'evidence': ''}):
            bad = [dict(r) for r in self.table]
            bad[first].update(change)
            self.assertTrue(problems(bad, self.summary, self.match), change)
        self.assertTrue(problems(self.table[:first] + self.table[first + 1:], self.summary, self.match))
        self.assertTrue(problems(self.table, self.summary, self.match[1:]))

    def test_progress_uses_this_list(self):
        row = json.loads((ROOT / 'research/progress.json').read_text())['components']['action-wire']
        self.assertEqual(row['total_function_windows'], self.summary['total_function_windows']['functions'])
        self.assertLessEqual(row['raw_equal_bodies'] + row['normalized_only_bodies'], row['total_function_windows'])
        self.assertIn('research/work-items/RE-010-node115-action-wire-binary-inventory/README.md', row['evidence'])
        self.assertFalse(row['gates']['identity'])

    def test_functions_without_a_body(self):
        self.assertEqual([r['start'] for r in self.match], ['0x28cd7a0', '0x538cd30', '0x5397b50'])
        gas, = [r for r in self.table if r['start'] == '0x46c6460']
        self.assertEqual((gas['window'], gas['registered_id']), ('raw-equal', 'node115-i3912-gas-auction-json-46c6460'))
        order, = [r for r in self.table if r['start'] == '0x2893980']
        self.assertEqual((order['counted'], order['window'], order['registered_id']),
                         ('yes', 'raw-equal', 'node115-i3912-order-pretty-2893980'))
        for start, name in [('0x20f00b0', 'node115-i3912-multisig-payload-20f00b0'),
                            ('0x421af50', 'node115-action-wire-oid-or-cloid-rmp-421af50'),
                            ('0x3bee640', 'node115-i3912-delayed-action-3bee640')]:
            row, = [r for r in self.table if r['start'] == start]
            self.assertEqual((row['counted'], row['window'], row['registered_id']), ('yes', 'raw-equal', name))
        for r in self.match:
            self.assertIn('l1/src/action/vote_global.rs:1504', r['evidence'])

    def test_rules_do_not_open_the_registry(self):
        for path in (PACKET / 'tool').glob('*.py'):
            self.assertNotIn("read_text())['shards']", path.read_text(), path.name)
            self.assertNotIn('load_registry', path.read_text(), path.name)

    @unittest.skipUnless(TARGET.is_file(), 'node #115 is not in this checkout')
    def test_extents(self):
        data = TARGET.read_bytes()
        if hashlib.sha256(data).hexdigest() != SHA:
            self.skipTest('node #115 is not materialized')
        sys.path.insert(0, str(ROOT / 'tools'))
        import fde_extents
        extents = {r['start']: r['end'] for r in fde_extents.fde_extents(data)[1]}
        for r in self.table:
            self.assertEqual(extents[int(r['start'], 16)], int(r['end'], 16), r['start'])

    def test_manifest(self):
        entries = manifest_entries((PACKET / "MANIFEST.sha256").read_text(encoding="utf-8"))
        files = {p.relative_to(PACKET).as_posix() for p in PACKET.rglob("*")
                 if p.is_file() and p.name != "MANIFEST.sha256"
                 and "__pycache__" not in p.parts}
        self.assertEqual(set(entries), files)
        for name, digest in entries.items():
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)


if __name__ == '__main__':
    unittest.main()
