"""RE-009 #3910. Audit compiler references and the Storage ownership boundary on Linux #115."""
from collections import Counter
import csv
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest


ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / 'research/work-items/RE-009-i3910-storage-integration'
sys.path.insert(0, str(HERE))
import edges as EDGES  # noqa: E402
TARGET = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'


def report(name):
    return json.loads((HERE / (name + '.json')).read_bytes())


def table(name):
    with (HERE / (name + '.tsv')).open() as stream:
        return list(csv.DictReader(stream, delimiter='\t'))


class StorageIdentity(unittest.TestCase):
    def test_overlapping_placements_have_one_registered_owner(self):
        sys.path.insert(0, str(ROOT / 'tools'))
        import byte_progress
        import unwind_compare_115 as unwind

        elf = unwind.load_target()
        self.assertEqual(unwind.SHA256, TARGET)
        rows = report('paired-sources')['rows']
        self.assertCountEqual([r['primary']['start'] for r in rows], [0x1568de0, 0x5c3edf0])
        windows = byte_progress.load_registry(ROOT)['windows']
        for row in rows:
            primary, second = row['primary'], row['additional']
            a = primary['start']
            live, = [w for w in windows if w['target'] == 'node115' and w['start'] == a]
            self.assertEqual(live, primary)
            self.assertEqual(live['end'], elf.fdes[a]['end'])
            target = elf.body(a, live['end'] - a)
            self.assertNotEqual(primary['source']['path'], second['source']['path'])
            for source in (primary, second):
                for k in ('start', 'end', 'target', 'target_body_sha256', 'component'):
                    self.assertEqual(source[k], live[k])
                self.assertFalse(source.get('relocations'))
                image = source['source']
                slot = (ROOT / image['path']).read_bytes()
                self.assertEqual(slot[image['offset']:image['offset'] + image['length']], target)
                self.assertEqual(image['body_sha256'], hashlib.sha256(target).hexdigest())
                self.assertEqual(image['body_sha256'], source['target_body_sha256'])
            if a == 0x1568de0:
                earlier = second['prior_candidate']
                p = HERE.parent / 'RE-009-i3910-arguments-proof'
                self.assertEqual(earlier, json.loads((p / 'prior.json').read_bytes()))
                self.assertEqual(earlier['comparison_mode'], 'extent-mismatch')
                self.assertEqual(earlier['source']['length'], 2399)
                self.assertEqual(earlier['target_body_sha256'], live['target_body_sha256'])
                observed = json.loads((ROOT / earlier['evidence']).read_bytes())
                self.assertEqual(observed['ours_sha256'], earlier['source']['body_sha256'])
                self.assertFalse(observed['matched'])
                proof = json.loads((p / 'records.json').read_bytes())
                self.assertEqual((len(proof['fields']), proof['placed_equal']), (54, 2364))

    def test_checkpoint_targets_and_remaining_fields(self):
        # A complete fresh-tree walk requires every slot. Include jump
        # destinations, and count a shared nested receiver only once.
        sys.path.insert(0, str(ROOT / 'tools'))
        import byte_progress
        import unwind_compare_115 as unwind

        slots = table('../RE-009-i3910-rayon41/slots')
        nested = table('../RE-009-i3910-rayon41/nested')
        self.assertEqual((len(slots), len(nested)), (59, 203))
        direct = {int(r[k], 16) for r in slots for k in ('visit', 'terminal', 'constructor')}
        children = {int(r[k], 16) for r in nested for k in ('visit', 'create') if r[k].startswith('0x')}
        self.assertEqual((len(direct), len(children - direct)), (84, 168))
        claims = table('checkpoint')
        self.assertEqual(len(claims), 252)
        required = direct | children
        self.assertEqual({int(r['start'], 16) for r in claims}, required)
        registry = byte_progress.load_registry(ROOT)
        windows = {w['start']: w for w in registry['windows']
                   if w['target'] == 'node115' and w['start'] in required}
        elf = unwind.load_target()
        self.assertEqual(unwind.SHA256, TARGET)
        tally = Counter()
        current = Counter()
        for row in claims:
            a = int(row['start'], 16)
            self.assertEqual(row['level'], 'slot' if a in direct else 'nested')
            w = windows[a]
            size = int(row['bytes'])
            self.assertEqual((w['id'], w['end'], elf.fdes[a]['end']), (row['id'], a + size, a + size))
            target = elf.body(a, size)
            self.assertEqual(hashlib.sha256(target).hexdigest(), row['target_body_sha256'])
            self.assertEqual(w['target_body_sha256'], row['target_body_sha256'])
            source = w['source']
            buf = (ROOT / source['path']).read_bytes()
            if source['encoding'] == 'hex':
                buf = bytes.fromhex(buf.decode())
            else:
                self.assertEqual(source['encoding'], 'binary')
            offset = source.get('offset', 0)
            body = buf[offset:offset+size]
            self.assertEqual(hashlib.sha256(body).hexdigest(), source['body_sha256'])
            allowed = set() if row['remaining_offsets'] == '-' else set(map(int, row['remaining_offsets'].split(',')))
            fields = []
            if ref := w.get('relocations'):
                fields = json.loads((ROOT / ref['path']).read_bytes())
                for key in ref['pointer']:
                    fields = fields[key]
            self.assertLessEqual({f['offset'] for f in fields}, allowed, row['id'])
            self.assertTrue(all(f.get('width', f.get('size', 4)) == 4 for f in fields))
            observed = byte_progress.compare(body, target, fields)
            self.assertTrue(observed['relocation_qualified'], row['id'])
            self.assertGreaterEqual(observed['raw_equal_bytes'], int(row['after']), row['id'])
            # The follow-up builds placed every remaining word except one
            # ambiguous reference to a zero-sized marker. Keep the earlier
            # 208-function comparison intact as the predecessor check.
            if a != 0x2600b50:
                self.assertFalse(fields, row['id'])
                self.assertEqual(body, target, row['id'])
            else:
                self.assertLessEqual({f['offset'] for f in fields}, {36})
            current.update(raw=observed['raw_equal_bytes'], exact=int(body == target),
                           masked=len(fields))
            self.assertGreaterEqual(int(row['after']), int(row['before']))
            self.assertLessEqual(len(allowed), int(row['prior_fields']))
            tally.update(size=size, before=int(row['before']), after=int(row['after']),
                         exact=int(not allowed), masked=len(allowed), prior=int(row['prior_fields']))
        self.assertEqual(tally, dict(size=84634, before=81160, after=84362, exact=208, masked=68, prior=889))
        self.assertGreaterEqual(current['raw'], 84630)
        self.assertGreaterEqual(current['exact'], 251)
        self.assertLessEqual(current['masked'], 1)

    def test_manifest_and_binary_replay(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-009-i3910-storage-integration/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'baseline/differences.tsv', 'baseline/extended.json', 'baseline/records.json', 'bindings.json', 'bindings.py', 'cells.tsv', 'checkpoint.tsv', 'data.tsv', 'edges.py', 'edges.tsv', 'entry8.json', 'functions.tsv', 'graph.json', 'historical-after.log', 'historical-before.log', 'indirect.tsv', 'liner-after.log', 'liner-before.log', 'linux32b.log', 'mapped.tsv', 'overlaps.json', 'paired-sources.json', 'profiles.tsv', 'rebased.tsv', 'recursive.tsv', 'remaining.tsv', 'review.json', 'review.py', 'sites.tsv', 'slots.tsv', 'src32b.sha256', 'wave32.json', 'wave33.json', 'wave34.json', 'wave38.json', 'wave45.json', 'wave46.json', 'wave48.json'])
        files = set()
        for line in (HERE / 'MANIFEST.sha256').read_text().splitlines():
            digest, name = line.split(None, 1)
            path = HERE / name
            self.assertTrue(path.resolve().is_relative_to(HERE) and path.is_file())
            self.assertNotIn(path, files)
            self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(), digest, name)
            files.add(path)
        self.assertEqual(files, {p for p in HERE.rglob('*') if p.is_file()
                                 and '__pycache__' not in p.parts and p != HERE / 'MANIFEST.sha256'})
        # This command rebuilds the graph and the compiler review from the
        # authenticated ELF, checks both tables, then joins them by field.
        subprocess.run([sys.executable, '-B', str(HERE / 'bindings.py')], check=True, cwd=ROOT)
        for name, key, minimum in [('review', 'target', 18), ('graph', 'target_sha256', 20),
                                   ('bindings', 'target', 34)]:
            data = report(name)
            self.assertEqual(data[key], TARGET)
            count = data.get('controls_rejected', len(data.get('controls', [])))
            self.assertGreaterEqual(count, minimum)

    def test_profile_and_field_census(self):
        rows = table('profiles')
        inventory = table('../RE-009-i3910-storage-function-inventory/inventory')
        sizes = {r['start_va']: int(r['size']) for r in inventory if r['set'] == 'A'}
        # 12 functions moved to foundation and abci later (RE-009-i3910-disputed-owners); this packet keeps its scope.
        self.assertEqual(len(sizes), 130)
        sizes |= {r['start']: int(r['bytes']) for r in rows if int(r['start'], 16) in EDGES.FORMER}
        self.assertEqual(len(sizes), 142)
        self.assertNotIn('0x51eb190', sizes)
        self.assertEqual(len(rows), len(sizes) + 1)
        self.assertEqual({r['start']: int(r['bytes']) for r in rows}, sizes | {'0x51eb190': 1625})
        self.assertNotIn('0x5a2ee00', sizes)  # consensus formatter in the original experiment
        counters, first = Counter(), Counter()
        for row in rows:
            counts = {k: int(row[k]) for k in ('bytes', 'fields', 'accepted', 'writable', 'differing')}
            self.assertEqual(counts['fields'], counts['accepted'] + counts['writable'] + counts['differing'])
            counters.update(counts)
            if row['start'] in sizes:
                first.update(counts)
        current = report('review')['first_party']
        self.assertEqual(dict(first), {k: current[k] for k in first})
        self.assertEqual((first['bytes'], first['fields'], first['writable']), (114795, 3231, 154))
        expanded = report('review')['expanded']
        self.assertEqual(dict(counters), {k: expanded[k] for k in counters})
        self.assertEqual((len(rows), counters['bytes'], counters['fields']), (143, 116420, 3272))
        self.assertGreaterEqual(counters['accepted'], 3109)
        remaining = [r for r in table('remaining') if r['caller'] in sizes or r['caller'] == '0x51eb190']
        self.assertEqual(len({(r['caller'], r['offset']) for r in remaining}), len(remaining))
        self.assertEqual(sum(r['current'] != 'cell' for r in remaining), counters['differing'])
        direct = report('bindings')['direct']
        self.assertEqual(direct['differences'], counters['differing'])
        self.assertEqual(sum(direct['bases'].values()), counters['fields'])
        self.assertEqual(direct['bases']['assembler'], 4)
        self.assertEqual(direct['bases']['rebased'], len(table('rebased')))
        self.assertEqual({(r['caller'], r['offset']) for r in remaining if r['current'] == 'cell'},
                         {(r['start'], r['field']) for r in table('cells')})
        self.assertEqual(counters['writable'], 157)
        self.assertEqual(sum(v['uses'] for v in direct['cells'].values()), 157)
        callbacks = [v['initializer'] for v in direct['cells'].values() if 'initializer' in v]
        self.assertEqual({v['start']: v['raw'] for v in callbacks},
                         {'0x15689d0': 331, '0x1568de0': 2364, '0x17785f0': 383})

    def test_original_inventory_and_current_owners(self):
        historical = table('mapped')
        starts = {r['start'] for r in historical}
        self.assertEqual(len(historical), 176)
        self.assertEqual(starts, {r['start'] for r in
                                  table('../RE-009-node115-storage-mapped-inventory/inventory')})
        first = {r['start'] for r in table('profiles')}
        counts = report('bindings')['mapped']
        self.assertEqual(counts['functions'], len(starts))
        self.assertEqual(len(starts & first), 88)
        self.assertEqual({r['start'] for r in historical if r['owner'] == 'storage'}, starts & first)
        self.assertEqual(counts['bytes'], 127957)
        self.assertEqual(counts['bytes'], sum(int(r['bytes']) for r in historical))
        self.assertEqual(counts['raw_equal_bytes'], sum(int(r['raw_equal_bytes']) for r in historical))
        self.assertEqual(counts['equal'], len(starts))
        self.assertEqual(counts['raw_equal_bytes'], counts['bytes'])
        self.assertEqual(counts.get('normalized', 0), 0)
        self.assertEqual(counts['relocation_bytes'], 0)
        for row in historical:
            differing = int(row['bytes']) - int(row['raw_equal_bytes'])
            self.assertGreaterEqual(differing, 0)
            self.assertLessEqual(differing, int(row['relocation_bytes']))
            self.assertEqual(row['comparison'], 'normalized' if differing else 'equal')
        for start in ('0x2dc2a60', '0x2dc31b0', '0x26a5890', '0x26a5f70', '0x1500e50'):
            row = next(r for r in historical if r['start'] == start)
            self.assertEqual((row['counted'], row['comparison'], row['relocation_bytes']),
                             ('-', 'equal', '0'))

    def test_static_and_dynamic_boundaries(self):
        graph, joined = report('graph'), report('bindings')
        for lane, count, size, transfers, cases, dynamic in (
                ('storage', 142, 114795, 181, 594, 20),
                ('dependency', 457, 150685, 362, 728, 151)):
            stats, sites = graph[lane], joined['indirect'][lane]
            self.assertEqual((stats['roots'], stats['equal_bytes'], stats['bytes']), (count, size, size))
            self.assertFalse(stats['missing_data'])
            for category in ('text_status', 'pointer_status', 'direct_pointer_status'):
                self.assertLessEqual(set(stats[category]), {'equal', 'normalized'})
            self.assertLessEqual(set(stats['data_status']), {'equal', 'pointers-only'})
            self.assertEqual(sum(r['lane'] == lane for r in table('edges')), stats['outward_operands'])
            self.assertEqual(sum(r['lane'] == lane for r in table('recursive')), stats['self_calls'])
            self.assertEqual(sum(r['lane'] == lane for r in table('sites')), transfers)
            self.assertEqual((sites['sites'], sites['cases'], sites['classes']['open']),
                             (transfers, cases, dynamic))
            self.assertEqual(sum(sites['classes'].values()), transfers)
        self.assertEqual(graph['storage']['masked_bytes_in_registry'], 0)
        self.assertEqual(joined['shared']['overlaps'], dict(proposals=9, retained=7, bytes=345, alignment=0, slots=8))
        self.assertEqual(joined['shared']['wave32'], dict(proposals=60, retained=60, bytes=2228, alignment=18, slots=0))
        self.assertEqual(joined['shared']['wave33'], dict(proposals=21, retained=18, bytes=988, alignment=0, slots=0))
        self.assertEqual(joined['shared']['wave34'], dict(proposals=5, retained=5, bytes=142, alignment=0, slots=0))
        self.assertEqual(joined['shared']['wave38'], dict(proposals=48, retained=48, bytes=1589, alignment=0, slots=17))
        self.assertEqual(joined['shared']['wave45'], dict(proposals=23, retained=22, bytes=973,
                                                        alignment=0, slots=0, upstream_only=94))
        self.assertEqual(joined['shared']['wave46'], dict(proposals=68, retained=68, bytes=2850,
                                                        alignment=0, slots=0, upstream_only=18))
        self.assertEqual(joined['shared']['wave48'], dict(proposals=12, retained=12, bytes=338,
                                                        alignment=0, slots=0, upstream_only=3))
        owners = report('wave38')
        self.assertEqual(sum(r['owners'][0] != r['owners'][1] for r in owners), 13)
        tracker = [r for r in table('sites') if r['start'] == '0x51eb190']
        self.assertEqual([(r['lane'], r['kind'], r['pc']) for r in tracker],
                         [('dependency', 'fixed', '0x51eb347'), ('dependency', 'fixed', '0x51eb35d')])
        bounds = table('../RE-009-i3910-evm-receivers/bounds')
        self.assertEqual(len(bounds), 9)
        self.assertEqual([r for r in table('sites') if r['pc'] in {b['pc'] for b in bounds}], bounds)
        self.assertEqual(Counter(r['kind'] for r in bounds), Counter(open=6, fixed=2, bounded=1))


if __name__ == '__main__':
    unittest.main()
