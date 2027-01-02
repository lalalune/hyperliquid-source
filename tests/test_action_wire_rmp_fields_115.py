"""RE-005 #3912. Check the MessagePack field witnesses on Linux x86-64 node #115."""
from collections import Counter
import copy
import json
from pathlib import Path
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT/'research/work-items/RE-005-i3912-action-rmp-fields'
sys.path.insert(0, str(HERE))
import rmp_fields as fields
from rmp_fields import calls, data, enum_calls


class RmpFields(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = data.model.load_image(data.NODE, data.SHA)
        cls.report, cls.archive, cls.log = fields.analyze(cls.image)
        cls.rows = cls.report['records']
        cls.schemas = cls.report['schemas']
        cls.inputs, cls.sites, _, _ = calls.compiler()

    def selected(self):
        for r in self.rows:
            for arm in r['arms']:
                if len(arm['candidates']) == 1:
                    yield r, arm, arm['candidates'][0]

    def test_replay(self):
        for name, text in data.render(self.report, self.archive, self.log).items():
            self.assertEqual((HERE/name).read_bytes(), text.encode(), name)
        self.assertEqual(self.report['fills'], [0, 255])
        self.assertEqual([r['placed'] for r in self.rows], [42, 17, 13, 40, 6, 33])
        self.assertEqual(sum(len(r['confirmed']) for r in self.rows), 329)
        self.assertEqual(len(self.archive), 63696)
        self.assertEqual(sum(r['before']['raw_equal_bytes'] for r in self.rows), 63161)
        self.assertEqual(sum(r['after']['raw_equal_bytes'] for r in self.rows), 63696)
        self.assertTrue(all(r['after']['relocation_qualified'] and r['after']['raw_equal'] and not r['relocations']
                            for r in self.rows))

    def test_disjoint_field_order_and_map_counts(self):
        totals = Counter()
        for r, arm, proof in self.selected():
            addr, end = proof['address'], proof['end']
            self.assertEqual(self.image.exact_fde(addr), (addr, end))
            self.assertNotIn(addr, self.inputs)
            if 'vote' in proof:
                totals['signer'] += 1
                self.assertEqual(arm['index'], 60)
                self.assertEqual(proof['vote']['name'], 'voteJail')
                self.assertEqual(proof['vote']['length'], 8)
                self.assertEqual(set(proof['labels']), {'voteJail', 'unjailSelf', 'jailSelf'})
                continue
            head, found, i = proof['header'], proof['fields'], arm['index']
            totals['direct' if 'tag_calls' in head else 'helper'] += 1
            self.assertEqual([w['key'] for w in found], self.schemas[i]['keys'])
            self.assertIn(i, fields.identify(self.schemas, head, found))
            wrong = dict(head, count=len(found)+1)
            self.assertNotIn(i, fields.identify(self.schemas, wrong, found))
            if len(found) > 1:
                self.assertNotIn(i, fields.identify(self.schemas, head, found[::-1]))
            if not found:
                self.assertEqual(self.schemas[i]['name'], 'TestnetReassessFeesAction')
                totals['empty'] += 1
            for j, witness in enumerate(found):
                totals['inline' if 'stores' in witness else 'literal'] += 1
                changed = found.copy()
                changed[j] = dict(witness, key=witness['key']+'X')
                self.assertNotIn(i, fields.identify(self.schemas, head, changed))
        self.assertEqual(totals, dict(signer=2, direct=130, helper=19, empty=4, inline=263, literal=158))

    def test_inline_bytes_and_conflicting_overlaps(self):
        changed = copy.copy(self.image)
        changed.blob = bytearray(self.image.blob)
        tested = overlaps = 0
        for _, _, proof in self.selected():
            for f in proof.get('fields', []):
                if 'stores' not in f:
                    continue
                pc = f['pc']
                start = self.image.fde(pc)[0]
                ops = list(enum_calls.instructions(self.image, start).values())
                index = next(i for i, x in enumerate(ops) if x.address == pc)
                self.assertEqual(fields.inline_key(self.image, ops, index), f if 'via' not in f else
                                 {k: v for k, v in f.items() if k not in ('helper', 'via')})
                marker = ops[index]
                offset = self.image.offset(pc)+marker.size-1
                self.assertEqual(changed.blob[offset], 0xa0+len(f['key']))
                changed.blob[offset] ^= 1
                corrupt = list(enum_calls.instructions(changed, start).values())
                bad = fields.inline_key(changed, corrupt, index)
                self.assertTrue(not bad or bad['key'] != f['key'])
                changed.blob[offset] ^= 1
                tested += 1
                seen = set()
                for addr, disp, text in f['stores']:
                    raw = bytes.fromhex(text)
                    positions = set(range(disp, disp+len(raw)))
                    common = positions & seen
                    seen |= positions
                    inst = next(x for x in ops if x.address == addr)
                    if not common or inst.operands[1].type != fields.X86_OP_IMM:
                        continue
                    pos = self.image.offset(addr)+inst.size-len(raw)+min(common)-disp
                    changed.blob[pos] ^= 1
                    corrupt = list(enum_calls.instructions(changed, start).values())
                    self.assertIsNone(fields.inline_key(changed, corrupt, index))
                    changed.blob[pos] ^= 1
                    overlaps += 1
        self.assertEqual(tested, 263)
        self.assertGreater(overlaps, 0)

    def test_cancel_items_and_wrong_writer(self):
        nested = direct = 0
        for r, arm, proof in self.selected():
            head = proof.get('header', {})
            if 'tag_calls' in head:
                ops = list(enum_calls.instructions(self.image, proof['address']).values())
                true = r['family']['anchor']
                other = next(x['family']['anchor'] for x in self.rows if x['start'] != r['start'])
                self.assertIsNotNone(fields.tag(ops, true))
                self.assertIsNone(fields.tag(ops, other))
                direct += 1
            if 'nested' not in head:
                continue
            i = arm['index']
            self.assertIn(i, (3, 4))
            self.assertEqual(self.schemas[i]['element']['keys'], ['a', 'o'] if i == 3 else ['asset', 'cloid'])
            for j, item in enumerate(head['nested']):
                self.assertIn(item['wrapper'], calls.branches(self.image, proof['address']))
                self.assertIn(item['item'], calls.branches(self.image, item['wrapper']))
                damaged = copy.deepcopy(head)
                damaged['nested'][j]['fields'][0]['key'] = 'wrong'
                self.assertNotIn(i, fields.identify(self.schemas, damaged, proof['fields']))
            nested += 1
        self.assertEqual((direct, nested), (130, 6))

    def test_complete_disjoint_runs_and_permuted_children(self):
        rows = {r['start']: r for r in self.rows}
        counts = Counter()
        for group in self.report['groups']:
            first, second = group['pairs']
            self.assertEqual(first['options'], second['options'])
            self.assertTrue(set(first['selected']).isdisjoint(second['selected']))
            self.assertIn({first['index'], second['index']}, ({15, 26}, {61, 62}))
            for k, indices in group['controls'].items():
                counts[k] += len(indices)
            for pair, rival in ((first, second), (second, first)):
                self.assertEqual(self.schemas[pair['index']]['keys'], self.schemas[rival['index']]['keys'])
                self.assertEqual(self.schemas[pair['index']]['types'], self.schemas[rival['index']]['types'])
                anchors = [[v['address']] for v in pair['json']]
                self.assertTrue(all(v['key'] == self.schemas[pair['index']]['name'] for v in pair['json']))
                self.assertEqual(list(fields.runs(self.image, anchors+pair['options'])), [pair['selected']])
                for j, s in enumerate(group['messagepack']):
                    only_wrong = copy.deepcopy(pair['options'])
                    only_wrong[j] = [rival['selected'][-2+j]]
                    self.assertEqual(list(fields.runs(self.image, anchors+only_wrong)), [])
                    arm, = [a for a in rows[s]['arms'] if a['index'] == pair['index']]
                    selected, = arm['candidates']
                    self.assertEqual(selected['pool'], group['pool'])
                    self.assertEqual(selected['address'], pair['selected'][-2+j])
                img = copy.copy(self.image)
                img.starts = sorted([*img.starts, min(pair['selected'])+1])
                self.assertEqual(list(fields.runs(img, anchors+pair['options'])), [])
        self.assertEqual(counts, dict(agree=138, ambiguous=60, missing=15))

    def test_whole_dispatchers_without_normalization(self):
        archive = bytes.fromhex((fields.PREV/'placed.hex').read_text(encoding='utf-8'))
        for r in self.rows:
            offset, size = self.image.offset(r['start']), r['end']-r['start']
            pos = r['source_offset']
            before = archive[pos:pos+size]
            linked = self.archive[pos:pos+size]
            self.assertEqual(linked, self.image.blob[offset:offset+size])
            self.assertEqual(r['source_body_sha256'], r['target_body_sha256'])
            self.assertNotEqual(before, linked)
            self.assertEqual(len(r['arms']), r['placed'])
            for arm in r['arms']:
                field = arm['offset']
                self.assertEqual(before[field:field+4], bytes(4))
                proof, = arm['candidates']
                self.assertEqual(r['start']+field+4+struct.unpack_from('<i', linked, field)[0],
                                 proof['address'])

    def test_historical_bytes_prior_aliases_and_shifts(self):
        history = ROOT/'research/work-items/RE-005-i3912-action-compiler-windows/historical.json'
        live = {w['start']: w for w in json.loads(history.read_bytes())}
        count = aliases = 0
        for idx, r in enumerate(self.rows):
            start, pos, size = r['start'], r['source_offset'], r['end']-r['start']
            window = live[start]
            prior = window['prior_candidate']
            for key in ('id', 'start', 'end', 'component', 'target', 'target_body_sha256', 'source_kind'):
                self.assertEqual(window[key], prior[key])
            self.assertEqual(ROOT/prior['evidence'], fields.PREV/'comparison.json')
            self.assertEqual(ROOT/window['evidence'], HERE/'comparison.json')
            self.assertEqual(ROOT/window['source']['path'], HERE/'placed.hex')
            self.assertEqual(window['source']['offset'], pos)
            self.assertEqual(window['relocations'], dict(path=window['evidence'], pointer=['records', idx, 'relocations']))
            body = self.archive[pos:pos+size]
            self.assertEqual(data.sha(body), window['source']['body_sha256'])
            loc = self.image.offset(start)
            target = self.image.blob[loc:loc+size]
            restored = bytearray(body)
            for arm in r['arms']:
                if len(arm['candidates']) != 1:
                    continue
                proof, = arm['candidates']
                field = arm['offset']
                dest = proof['address']
                for i in proof['aliases']:
                    off = self.sites[start][i]
                    self.assertIn(i, r['confirmed'])
                    self.assertEqual(struct.unpack_from('<i', body, off)[0]+start+off+4, dest)
                    aliases += 1
                bad = bytearray(body)
                struct.pack_into('<i', bad, field, dest+8-start-field-4)
                self.assertFalse(data.compare(bad, target, r['relocations'])['relocation_qualified'])
                restored[field:field+4] = bytes(4)
                count += 1
            self.assertEqual(data.sha(restored), prior['source']['body_sha256'])
        self.assertEqual((count, aliases), (151, 9))
