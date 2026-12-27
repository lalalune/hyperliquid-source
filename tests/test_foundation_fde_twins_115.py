"""Recheck every registered foundation FDE twin against the captured node #115 bytes."""
from hashlib import sha256
import bisect
import csv
import json
from pathlib import Path
import struct
import sys
import unittest

from replaced_rows import ReplacedRows

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
from byte_progress import compare, load_registry

HERE = ROOT / 'research/work-items/RE-001-node115-foundation-fde-twins'
ELF = ROOT / 'artifacts/node/115/hl-node'
TARGET = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'

# Twins whose relocated operands name other code; the extent now has its own compiled window.
REOWNED = {'node115-fde-twin-564d360': 'node115-constants-chain-debug-564d360'}


class FoundationFdeTwins(unittest.TestCase):
    RECORDS, PREFIX = 'windows.json', 'node115-fde-twin-'

    @classmethod
    def setUpClass(cls):
        cls.elf = ELF.read_bytes()
        cls.doc = json.loads((HERE / cls.RECORDS).read_bytes())
        reg = load_registry(ROOT)
        cls.reg = {w['id']: w for w in reg['windows']}
        cls.pinned = reg['evidence_sha256']
        shoff, = struct.unpack_from('<Q', cls.elf, 40)
        shnum, = struct.unpack_from('<H', cls.elf, 60)
        cls.secs = [struct.unpack_from('<IIQQQQ', cls.elf, shoff + 64 * i) for i in range(shnum)]

    def read(self, va, n):
        for _, typ, fl, addr, off, size in self.secs:
            if fl & 4 and addr <= va and va + n <= addr + size:
                return self.elf[off + va - addr: off + va - addr + n]
        raise AssertionError(hex(va))

    def rodata(self, va, size):
        for _, typ, flags, addr, off, length in self.secs:
            if typ == 1 and (flags & 7) == 2 and addr <= va and va + size <= addr + length:
                return self.elf[off + va - addr:off + va - addr + size]
        raise AssertionError(hex(va))

    def source(self, w):
        data = (ROOT / w['source']['path']).read_bytes()
        if w['source'].get('encoding') == 'hex':
            data = bytes.fromhex(data.decode('ascii'))
        b = w['source'].get('offset', 0)
        return data[b:b + w['end'] - w['start']]

    def chain(self, w):
        # Sources of w and of every earlier record of the same window (same id and extent).
        out = [w['source']]
        while 'prior_candidate' in w:
            prior = w['prior_candidate']
            if 'path' in prior:
                old = json.loads((ROOT / prior['path']).read_bytes())
                for key in prior['pointer']:
                    old = old[key]
            else:
                old = {k: v for k, v in w.items() if k != 'prior_candidate'} | prior
            if any(old.get(key) != w[key] for key in ('id', 'start', 'end', 'target_body_sha256')):
                break
            w = old
            out.append(w['source'])
        return out

    def unlinked(self, w, source):
        # A later placement may promote the canonical row; twins reuse its archived compiler bytes.
        # A later placement may also promote the twin row itself; its prior_candidate keeps the twin record.
        accept = source if callable(source) else (lambda s: s == source)
        while not accept(w['source']) and 'prior_candidate' in w:
            prior = w['prior_candidate']
            if 'path' in prior:
                path = prior['path']
                data = (ROOT / path).read_bytes()
                self.assertEqual(self.pinned[path], sha256(data).hexdigest())
                old = json.loads(data)
                for key in prior['pointer']:
                    old = old[key]
            else:
                old = {k: v for k, v in w.items() if k != 'prior_candidate'} | prior
            for key in ('id', 'start', 'end', 'target_body_sha256'):
                self.assertEqual(old[key], w[key])
            w = old
        return w

    def test_identity_and_pin(self):
        self.assertEqual(sha256(self.elf).hexdigest(), TARGET)
        self.assertEqual(self.doc['target_sha256'], TARGET)
        path = str(HERE.relative_to(ROOT) / self.RECORDS)
        self.assertEqual(self.pinned[path], sha256((HERE / self.RECORDS).read_bytes()).hexdigest())
        self.assertFalse(self.doc['captured_binary_executed'])

    @unittest.skipUnless((ROOT / 'work/index/node-115-fde.tsv').is_file(), 'make fde-index output not present')
    def test_every_twin_is_a_complete_unique_fde(self):
        fde = {}
        with open(ROOT / 'work/index/node-115-fde.tsv') as fh:
            for row in csv.DictReader(fh, delimiter='\t'):
                fde[int(row['start_va'], 16)] = int(row['end_va'], 16)
        # Check the actual owner of each whole FDE, including the later Chain::fmt placement.
        # Prefix maxima also detect a long earlier window, regardless of its distance in the list.
        spans = sorted((w['start'], w['end'], w['id']) for w in self.reg.values() if w['target'] == 'node115')
        starts = [s for s, _, _ in spans]
        prior_max = [0]
        for _, end, _ in spans:
            prior_max.append(max(prior_max[-1], end))
        for r in self.doc['records']:
            self.assertEqual(fde.get(r['start']), r['end'], r['id'])
            left = bisect.bisect_left(starts, r['start'])
            right = bisect.bisect_left(starts, r['end'])
            owner = REOWNED.get(r['id'], r['id'])
            self.assertLessEqual(prior_max[left], r['start'], r['id'])
            self.assertEqual(spans[left:right], [(r['start'], r['end'], owner)])

    def test_recompare_and_negative_controls(self):
        self.assertEqual(len(self.doc['records']), self.doc['summary']['twins'])
        total = 0
        # The earlier audit lists the 19 former associations. Replay every active row.
        self.assertFalse([r['id'] for r in self.doc['records'] if r['canonical'] not in self.reg])
        for i, r in enumerate(self.doc['records']):
            if r['id'] in REOWNED:
                new = self.reg[REOWNED[r['id']]]
                self.assertNotIn(r['id'], self.reg)
                self.assertEqual((new['start'], new['end']), (r['start'], r['end']))
                self.assertEqual(new['component'], 'constants')
                self.assertEqual(new['source']['path'], 'research/work-items/RE-015-node115-chain-debug-564d360/ours.bin')
                target = self.read(r['start'], r['end'] - r['start'])
                self.assertEqual(sha256(target).hexdigest(), r['target_body_sha256'])
                self.assertEqual(new['target_body_sha256'], r['target_body_sha256'])
                # The differing tables distinguish Chain from the archived std twin.
                refs = [r['start'] + off + 4 + struct.unpack_from('<i', target, off)[0] for off in (9, 20)]
                self.assertEqual(refs, [0x458700, 0x64ab968])
                sizes = struct.unpack('<4Q', self.rodata(refs[0], 32))
                ptrs = {}
                for _, typ, _, _, off, length in self.secs:
                    if typ == 4:  # SHT_RELA
                        for slot, info, addend in struct.iter_unpack('<QQq', self.elf[off:off + length]):
                            if refs[1] <= slot < refs[1] + 32:
                                self.assertEqual(info, 8)
                                self.assertNotIn(slot, ptrs)
                                ptrs[slot] = addend
                self.assertEqual([self.rodata(ptrs[refs[1] + i * 8], n) for i, n in enumerate(sizes)],
                                 [b'Local', b'Sandbox', b'Testnet', b'Mainnet'])
                total += len(target)
                continue
            canon = self.chain(self.reg[r['canonical']])
            w = self.unlinked(self.reg[r['id']], lambda src: src in canon)
            c = self.unlinked(self.reg[r['canonical']], w['source'])
            self.assertEqual(w['source'], c['source'])
            if r['relocations']:
                self.assertEqual(w['relocations']['pointer'], ['records', i, 'relocations'])
            else:
                self.assertNotIn('relocations', w)
            target = self.read(r['start'], r['end'] - r['start'])
            self.assertEqual(sha256(target).hexdigest(), w['target_body_sha256'])
            src = self.source(c)
            res = compare(src, target, r['relocations'])
            self.assertTrue(res['relocation_qualified'], r['id'])
            self.assertEqual(res['raw_equal_bytes'], r['comparison']['raw_equal_bytes'])
            masks = {o + k for x in r['relocations'] for o in [x['offset']] for k in range(4)}
            probe = next(o for o in range(len(target)) if o not in masks)
            bad = bytearray(target); bad[probe] ^= 0xff
            self.assertFalse(compare(src, bytes(bad), r['relocations'])['relocation_qualified'])
            for d in r['relocation_destinations']:
                self.assertEqual(d['same_destination'], d['va'] == d['canonical_va'])
            total += len(target)
        self.assertEqual(total, self.doc['summary']['bytes'])


# 0x2a02740 calls anyhow construct::<http::Error> 0x2a02530 (RE-002-i11389-p12-anyhow-http-error),
# so it is the http::Error conversion, not the secp256k1 one its FDE twin canonical is.
PROMOTED_OWNER = {'node115-fde-deptwin-2a02740': (
    'research/work-items/RE-002-i11389-p12-anyhow-http-error/bodies.bin', 'foundation', 'vendored-crates')}


class DependencyFdeTwins(FoundationFdeTwins):
    RECORDS, PREFIX = 'windows-dependency.json', 'node115-fde-deptwin-'

    def test_scope(self):
        self.assertGreater(len(self.doc['records']), 0)
        # Four serde_core visitors have the same formatter instructions as
        # core::fmt::Error, but pass a different five-byte string to write_str.
        visitors = {0x1529cc0, 0x16f0ff0, 0x26a1c00, 0x38db760}
        seen = set()
        for r in self.doc['records']:
            c = self.reg[r['canonical']]
            self.assertTrue(r['id'].startswith(self.PREFIX))
            self.assertLess(r['start'], 0x3c04e80, r['id'])
            self.assertNotEqual(c['component'], 'foundation')
            self.assertIn('dependency', c)
            w = self.reg[r['id']]
            if r['start'] in visitors:
                self.assertEqual(c['id'], 'node115-action-wire-entry-4592ab0')
                self.assertEqual(c['dependency'], 'rust-core')
                self.assertEqual(w['dependency'], 'vendored-crates')
                self.assertEqual(w['component'], 'action-wire')
                for row, address, value in ((w, 0x94518f, b'usize'), (c, 0x7d9d2f, b'Error')):
                    body = self.read(row['start'], row['end'] - row['start'])
                    self.assertEqual(len(body), 25)
                    self.assertEqual(body[11:14], bytes.fromhex('488d35'))
                    self.assertEqual(body[18:], bytes.fromhex('ba05000000ffe0'))
                    self.assertEqual(row['start'] + 18 + struct.unpack_from('<i', body, 14)[0], address)
                    self.assertEqual(self.rodata(address, 5), value)
                seen.add(r['start'])
            elif r['id'] in PROMOTED_OWNER:
                # Compiled promotion that identified different code than the canonical (rule (h)).
                self.assertIn('prior_candidate', w)
                self.assertEqual(w['source']['path'], PROMOTED_OWNER[r['id']][0])
                self.assertEqual((w['component'], w['dependency']), PROMOTED_OWNER[r['id']][1:])
                continue
            else:
                self.assertEqual(w['dependency'], c['dependency'])
            self.assertEqual(w['component'], c['component'])
        self.assertEqual(seen, visitors)


FWD_DEP = ('174d300', '174d520', '174def0', '174e620', '174e670', '174f040', '174f360')


class ComponentFdeTwins(FoundationFdeTwins):
    RECORDS, PREFIX = 'windows-component.json', 'node115-fde-comptwin-'

    def test_first_party_component_canonicals_lower_half(self):
        self.assertGreater(len(self.doc['records']), 0)
        for r in self.doc['records']:
            c = self.reg[r['canonical']]
            self.assertLess(r['start'], 0x3c04e80, r['id'])
            self.assertNotEqual(c['component'], 'foundation')
            # serde_core Expected::fmt by symbol (RE-015-node115-constants-cgu-order); the
            # canonical was tagged after these records were written, and its twin follows it.
            # evm-rpc forwarder drop glue for http/hyper/h2/futures-channel types was re-tagged as
            # vendored-crates after review (3922); its twins follow the canonical tag.
            tagged = {'node115-fp-w4-17785b0'} | {'node115-fp-i3922-forwarder-drop-' + a for a in FWD_DEP}
            # Arc::drop_slow is alloc code (RE-002-node115-alloc-owner-corrections).
            upstream = ('vendored-crates' if r['canonical'] in tagged else
                        'rust-alloc' if r['canonical'] == 'node115-fp-consensus-5a8c0f0' else None)
            self.assertEqual(c.get('dependency'), upstream)
            self.assertNotIn('twin', c['id'])
            self.assertEqual(self.reg[r['id']].get('dependency'), upstream)
            self.assertEqual(self.reg[r['id']]['component'], c['component'])
            if 'prior_candidate' not in self.reg[r['id']]:  # promoted entries keep the label their promotion set
                self.assertIn('every relocation destination equals the canonical one', self.reg[r['id']]['label'])

    def test_strict_components_keep_canonical_destinations(self):
        for r in self.doc['records']:
            if True:  # rule (h) applies to every component canonical since the #3929 follow-up
                self.assertTrue(all(d['same_destination'] for d in r['relocation_destinations']), r['id'])
        self.assertNotIn('node115-fde-comptwin-36b1600', self.reg)
        self.assertNotIn('node115-fde-comptwin-2bcbbf0', self.reg)
        self.assertNotIn('node115-fde-comptwin-14d3480', self.reg)


class RetiredUpperCanonicals(unittest.TestCase):
    def test_original_comparisons_and_six_destination_replacements(self):
        image = ELF.read_bytes()
        proof = json.loads((HERE / 'retired-canonicals.json').read_bytes())
        self.assertEqual(sha256(image).hexdigest(), proof['target_sha256'])
        self.assertEqual(proof['target_sha256'], TARGET)
        registry = load_registry(ROOT)
        live = {w['id']: w for w in registry['windows']}
        active = {r['id']: r for r in json.loads((HERE / 'windows.json').read_bytes())['records']}
        chain = ReplacedRows(ROOT, registry)
        initial = json.loads((HERE / 'rule-h-audit.json').read_bytes())['sets']['windows.json']
        self.assertEqual(set(initial['canonical_not_registered']), {p['record']['id'] for p in proof['originals']})
        self.assertEqual(len(proof['originals']), 19)
        self.assertEqual(len(proof['retired']), 16)
        self.assertEqual(set(proof['reassigned']), {'0x27760e0', '0x2c87cd0', '0x2dda650'})
        self.assertEqual(sha256((ROOT / proof['retirement']).read_bytes()).hexdigest(), proof['retirement_sha256'])
        changed = 0
        for original, audit in zip(proof['originals'], proof['comparisons'], strict=True):
            r = original['record']
            self.assertEqual(audit['id'], r['id'])
            size = r['end'] - r['start']
            self.assertEqual(r['start'], int(audit['start'], 16))
            source = audit['compiler']
            off = source['offset']
            raw = (ROOT / source['path']).read_bytes()[off:off + size]
            self.assertEqual(sha256(raw).hexdigest(), r['source_body_sha256'])

            def replay(start, digest):
                # The authenticated #115 .text mapping has VA minus file offset 0x1000.
                body = image[start - 0x1000:start - 0x1000 + size]
                self.assertEqual(sha256(body).hexdigest(), digest)
                result = compare(raw, body, r['relocations'])
                self.assertTrue(result['relocation_qualified'])
                return [hex(start + f['offset'] + struct.unpack_from('<i', body, f['offset'])[0] - f['addend'])
                        for f in r['relocations']]

            lower = replay(r['start'], r['target_body_sha256'])
            upper = replay(r['canonical_start'], audit['retired_target_sha256'])
            sibling = replay(int(audit['sibling_start'], 16), audit['sibling_target_sha256'])
            self.assertEqual((lower, upper, sibling),
                             (audit['lower_destinations'], audit['retired_destinations'], audit['sibling_destinations']))
            self.assertNotEqual(upper, sibling)
            changed += sum(x != y for x, y in zip(lower, sibling, strict=True))
            if lower != sibling:
                self.assertIn(audit['start'], proof['retired'])
                self.assertNotIn(r['id'], active)
                self.assertNotIn(r['id'], live)
                self.assertEqual(audit['same_destinations_live'], [])
                continue
            self.assertIn(audit['start'], proof['reassigned'])
            row = active[r['id']]
            self.assertEqual(row['canonical'], 'node115-fp-abci-batch-input-vector-drop-22fc7f0')
            chain.pinned(live[r['id']], lambda old: old['source'] == source)
            self.assertEqual([d['canonical_va'] for d in row['relocation_destinations']], sibling)
            self.assertEqual(len(lower), 6)
            self.assertTrue(all(d['same_destination'] for d in row['relocation_destinations']))
            for i, f in enumerate(row['relocations']):
                # A relocation-only mutation still passes the byte mask and must fail destination equality.
                changed_body = bytearray(image[r['start'] - 0x1000:r['end'] - 0x1000])
                j = f['offset']
                changed_body[j] ^= 1
                self.assertTrue(compare(raw, bytes(changed_body), row['relocations'])['relocation_qualified'])
                actual = r['start'] + j + struct.unpack_from('<i', changed_body, j)[0] - f['addend']
                self.assertNotEqual(hex(actual), sibling[i])
        self.assertEqual(changed, 53)


if __name__ == '__main__':
    unittest.main()
