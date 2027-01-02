"""RE-005 #3912. Direct callees with every Action dispatcher withheld."""
from collections import Counter
import copy
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT/'research/work-items/RE-005-i3912-action-dispatch-calls'
sys.path.insert(0, str(HERE))
import dispatch_calls as calls
from dispatch_calls import data


class DispatcherCalls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = data.model.load_image(data.NODE, data.SHA)
        cls.report, cls.archive, cls.lines = calls.analyze(cls.image)
        cls.rows = cls.report['records']
        cls.older = bytes.fromhex((calls.DATA/'placed.hex').read_text(encoding='utf-8'))
        cls.prev = json.loads((calls.DATA/'comparison.json').read_bytes())['records']
        cls.inputs, cls.sites, cls.symbols, cls.templates = calls.compiler()

    def test_reproduce_and_account(self):
        for path, text in data.render(self.report, self.archive, self.lines).items():
            self.assertEqual(data.sha((HERE/path).read_bytes()), data.sha(text.encode()), path)
        self.assertEqual((len(self.rows), len(self.archive)), (11, 112264))
        self.assertEqual((self.report['templates'], self.report['child_matches']), (340, 706))
        self.assertEqual(self.report['redactions'], [0, 255])
        self.assertEqual(sum(r['before']['raw_equal_bytes'] for r in self.rows), 108872)
        self.assertEqual(sum(r['after']['raw_equal_bytes'] for r in self.rows), 111139)
        counts = Counter(line.split('\t')[3] for line in self.lines.splitlines()[1:])
        self.assertEqual(counts, dict(ambiguous=7, unresolved=314, prior=1, new=678))
        self.assertEqual(sum(len(r['relocations']) for r in self.rows), 321)
        self.assertTrue(all(not r['after']['raw_equal'] for r in self.rows))

    def test_historical_window_and_exact_restore(self):
        history = ROOT/'research/work-items/RE-005-i3912-action-compiler-windows/historical.json'
        live = {w['start']: w for w in json.loads(history.read_bytes())}
        for i, (row, old) in enumerate(zip(self.rows, self.prev, strict=True)):
            current = live[row['start']]
            base = 'research/work-items/RE-005-i3912-action-'
            chain = ['rmp-fields', 'rmp-calls', 'enum-calls', 'dispatch-calls']
            for step, earlier in zip(chain, chain[1:]):
                if current['evidence'] == f'{base}{step}/comparison.json':
                    current = current['prior_candidate']
                    self.assertEqual(current['evidence'], f'{base}{earlier}/comparison.json')
            previous = current['prior_candidate']
            for key in ('start', 'end', 'id', 'target', 'component', 'source_kind', 'target_body_sha256'):
                self.assertEqual(current[key], previous[key])
            self.assertEqual(current['source']['body_sha256'], row['source_body_sha256'])
            self.assertEqual(previous['source']['body_sha256'], row['prior_sha256'])
            self.assertEqual(ROOT/current['source']['path'], HERE/'placed.hex')
            self.assertEqual(ROOT/current['relocations']['path'], HERE/'comparison.json')
            self.assertEqual(current['relocations']['pointer'], ['records', i, 'relocations'])
            self.assertEqual(current['source']['offset'], row['source_offset'])
            size = row['end']-row['start']
            pos = row['source_offset']
            body = bytearray(self.archive[pos:pos+size])
            self.assertEqual(data.sha(body), row['source_body_sha256'])
            for field in old['relocations']:
                if field not in row['relocations']:
                    off = field['offset']
                    body[off:off+4] = bytes(4)
            self.assertEqual(data.sha(body), row['prior_sha256'])

    def test_individual_wrong_destinations_and_ambiguous_sites(self):
        shifted = 0
        for row, old in zip(self.rows, self.prev, strict=True):
            start, size = row['start'], row['end']-row['start']
            pos = old['source_offset']
            src = self.older[pos:pos+size]
            pos = self.image.offset(start)
            target = self.image.blob[pos:pos+size]
            keep = {f['offset'] for f in row['relocations']}
            for arm in row['arms']:
                off = arm['offset']
                if len(arm['candidates']) != 1:
                    self.assertIn(off, keep)
                    continue
                self.assertNotIn(off, keep)
                changed = copy.deepcopy(arm)
                changed['candidates'][0]['address'] += 8
                trial = [changed if a is arm else a for a in row['arms']]
                if not any(f['offset'] == off for f in old['relocations']):
                    with self.assertRaisesRegex(ValueError, 'prior call disagreement'):
                        calls.link(start, src, old['relocations'], trial)
                    continue
                wrong, fields, _ = calls.link(start, src, old['relocations'], trial)
                self.assertFalse(data.compare(wrong, target, fields)['relocation_qualified'])
                shifted += 1
        self.assertEqual(shifted, 678)

    def test_recursive_witnesses_and_redaction(self):
        held = set(self.inputs)
        red = calls.redact(self.image, self.inputs, 0xa5)
        for row in self.rows:
            start, family = row['start'], row['family']
            off = red.offset(start)
            self.assertEqual(red.blob[off:off+row['end']-start], b'\xa5'*(row['end']-start))
            arm, = [a for a in row['arms'] if self.symbols[a['index']].endswith(calls.MULTI)]
            choice, = arm['candidates']
            self.assertNotIn(choice['address'], held)
            if family['role'] == calls.STRUCT:
                path = family['recursive_path']
                self.assertEqual((path[0], path[-1]), (choice['address'], start))
                self.assertFalse(set(path[:-1]) & held)
                for caller, dest in zip(path, path[1:]):
                    self.assertIn(dest, calls.branches(red, caller))
            else:
                self.assertEqual(choice['address'], family['outer'])
                self.assertGreaterEqual(len(family['callers']), 2)
                self.assertFalse(set(family['callers']) & held)
                for caller in family['callers']:
                    self.assertTrue({start, family['anchor']} <= calls.branches(red, caller))
                addr = family['keys'][0]
                p = red.offset(addr)
                red.blob[p] ^= 1
                self.assertFalse(calls.key_run(red, family['payload']))
                red.blob[p] ^= 1

    def test_reject_wrong_child_and_missing_literal(self):
        item = next(a for a in self.rows[0]['arms'] if len(a['candidates']) == 1
                    and a['candidates'][0]['kind'] == 'struct')
        proof = item['candidates'][0]
        addr = proof['address']
        body, pairs = self.templates[self.symbols[item['index']], proof['compiler']]
        self.assertTrue(calls.match(self.image, addr, body, pairs))
        self.assertIsNone(calls.match(self.image, addr, bytes([body[0]^1])+body[1:], pairs))
        fake = copy.deepcopy(pairs)
        key = next(ref for _, ref in fake if ref[0] == 'bytes' and ref[1])
        key[1] = bytes([bytes.fromhex(key[1])[0]^1]).hex()+key[1][2:]
        self.assertIsNone(calls.match(self.image, addr, body, fake))

    def test_shared_inner_enum_does_not_identify_the_outer_writer(self):
        # The unfiltered rule originally yielded five plausible but wrong
        # predictions. Repeat the negative comparison with those templates.
        archive = (data.ALT/'bodies.bin').read_bytes()
        doc = json.loads((data.ALT/'comparison.json').read_bytes())
        extra = {}
        for r in doc['records']:
            if r['symbol'] != self.symbols[21] or r['refers'][0][0] != 'table':
                continue
            pos = r['source_offset']
            body = archive[pos:pos+r['end']-r['start']]
            self.assertEqual(data.sha(body), r['source_body_sha256'])
            key = r['symbol'], data.sha(body)
            self.assertNotIn(key, self.templates)
            extra[key] = body, list(zip(r['relocations'], r['refers'], strict=True))
        red = calls.redact(self.image, self.inputs, 0)
        found = calls.children(red, extra, self.inputs)
        rejected = 0
        for row in self.rows:
            arm, = [a for a in row['arms'] if a['index'] == 21]
            self.assertEqual(arm['candidates'], [])
            writer = row['family']['anchor']
            for (_, dest), variants in found.items():
                if not any(n == calls.WRITE and v == writer for edges in variants.values()
                           for n, v, _ in edges):
                    continue
                pc = row['start']+arm['offset']
                pos = self.image.offset(pc)
                actual = int.from_bytes(self.image.blob[pos:pos+4], 'little', signed=True)
                self.assertNotEqual(dest, pc+4+actual)
                rejected += 1
        self.assertEqual(rejected, 5)

    def test_wrong_opcode_bounds_and_duplicate(self):
        row = self.rows[0]
        arm = row['arms'][0]
        calls_only = self.prev[0]['relocations']
        src = self.older[:row['end']-row['start']]
        for off in (0, -1, len(src)-2):
            with self.assertRaisesRegex(ValueError, 'call site'):
                calls.link(row['start'], src, calls_only, [dict(arm, offset=off)])
        with self.assertRaisesRegex(ValueError, 'call site'):
            calls.link(row['start'], src, calls_only, [arm, arm])
        with self.assertRaisesRegex(ValueError, 'PLT32 inventory'):
            calls.link(row['start'], src, calls_only, row['arms'][1:])
        corrupted = bytearray(src)
        corrupted[arm['offset']-1] = 0xe9
        with self.assertRaisesRegex(ValueError, 'call site'):
            calls.link(row['start'], corrupted, calls_only, row['arms'])


if __name__ == '__main__':
    unittest.main()
