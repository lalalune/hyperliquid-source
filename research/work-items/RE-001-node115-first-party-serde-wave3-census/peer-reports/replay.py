"""RE-001. Static replay of #115 Serde Wave 3/4 owners, helpers and negative trials."""
from collections import Counter
import importlib.util
import json
from pathlib import Path
import struct
import sys

ROOT = Path(__file__).resolve().parents[4]
sys.path.insert(0, str(ROOT / 'tools'))
from byte_progress import compare, load_registry
from fde_extents import fde_extents
from visitor_reports import ACTIONS, LINKS, DEX, TARGET, VisitorReports, destination, digest

if not __debug__:
    raise RuntimeError('enable assertions')


def archive(name, pin):
    data = (ROOT / LINKS).with_name(name).read_bytes()
    assert digest(data) == pin
    return {r['id']: r for r in json.loads(data)['windows']}


def field_symbol(option, at):
    return next(f['code'] for f in option['fields'] if f['offset'] == at)


def check_choice(reader, live, own, target, at, actual):
    """Keep direct observations distinct from the historical prediction categories."""
    ident = live['id']
    _, link = reader.direct[live['evidence']][ident]
    if live['evidence'] == DEX:
        off = link['rejected_offset']
        trial = dex_bad[off:off+len(target)]
        assert link['rejected_flip_byte'] == 0 and trial[0] == target[0] ^ 1 and trial[1:] == target[1:]
        print('DEX REJECT', hex(own['start']), 'offset 0', flush=True)
        return 'dex'
    assert live['prior_candidate'] == previous[ident]
    assert symbols[ident]['body_sha256'] == own['source_body_sha256']
    first, *others = symbols[ident]['options']
    choice = link.get('replacement_source')
    if not choice:
        assert own['family_kind'] == 'struct' and field_symbol(first, at).endswith('13unknown_field')
        assert ident not in refuted
        return 'original'
    chosen = next(opt for opt in others if opt['symbol'] == choice['symbol'])
    assert own['family_kind'] == 'enum' and field_symbol(first, at).endswith('15unknown_variant')
    assert field_symbol(chosen, at).endswith('13unknown_field')
    if choice['reason'] == 'kind-corrected':
        trial = refuted[ident]
        assert trial['resolved_by_replacement'] and len(trial['fields']) == 1
        rejected = trial['fields'][0]
        alt = rejected['destination']
        assert rejected['offset'] == at and actual != alt and reader.error_kind(alt) == b'variant'
        assert alt in fdes
        wrong = bytearray(target)
        struct.pack_into('<i', wrong, at, alt - own['start'] - at - 4)
        assert not compare(wrong, target, link['relocations'])['relocation_qualified']
        print('VARIANT REJECT', hex(own['start']), at, hex(alt), 'FDE', hex(fdes[alt][1]), flush=True)
    else:
        assert choice['reason'] == 'stand-in-replaced' and ident not in refuted
    return choice['reason']


def reject(reader, index):
    r = action['records'][index]
    key = r['start'], r['end']
    live = reader.active[key]
    prior = live['prior_candidate']
    assert not reader.repeats(path, raw+b' ', action)
    assert not reader.repeats(path.with_name('other.json'), raw, action)
    assert not reader.repeats(path, raw, dict(action, target_sha256='0'*64))
    for change in (dict(start=key[0]+1), dict(end=key[1]-1)):
        assert not reader.repeats(path, raw, dict(action, records=[{**r, **change}]))
    changes = (dict(id='foreign'), dict(component='other'), dict(target='other'),
               dict(start=key[0]+1), dict(end=key[1]-1), dict(target_body_sha256='0'*64),
               dict(source=dict(live['source'], offset=live['source']['offset']+1)),
               dict(prior_candidate=dict(prior, id='foreign')),
               dict(prior_candidate=dict(prior, source=dict(prior['source'], body_sha256='0'*64))),
               dict(prior_candidate=dict(prior, relocations=dict(prior['relocations'], pointer=[]))))
    for change in changes:
        reader.active[key] = {**live, **change}
        assert reader.owner(key) is None
    reader.active[key] = live
    own, body, target = reader.owner(key)
    def same(row=r, original=own, source=body, image=target):
        return reader.same(ACTIONS + '/records.json', action, row, original, source, image)
    assert not same(row=dict(r, own=False)) and not same(row=dict(r, sha256='0'*64))
    assert not same(original=dict(own, table_va=own['table_va']+16))
    assert not same(original=dict(own, strings=list(reversed(own['strings']))))
    assert not same(source=bytes([body[0] ^ 1]) + body[1:])
    assert not same(original=dict(own, relocations=own['relocations'][1:]))
    at = next(f['offset'] for f in action['models'][r['model']]['fields']
              if f.get('role', '').endswith('::unknown_field'))
    bad = bytearray(target)
    struct.pack_into('<i', bad, at, 0x17fbba0 - key[0] - at - 4)
    assert not same(image=bad)
    print('REJECT', 5 + len(changes) + 7, 'detached controls on record', index, flush=True)


work = ROOT / 'research/work-items'
registry = load_registry(ROOT)
path = work / ACTIONS / 'records.json'
raw = path.read_bytes()
action = json.loads(raw)
previous = archive('previous.json', 'c50c88a7f6939311fd4bd29a564b33717ca7618733b183b4fc210799f25c8414')
symbols = archive('symbols.json', '512f59401de5006378ead8db6a0037f8ee9ed0fd5a4d4cae9c600f42911fee30')
links = json.loads((ROOT / LINKS).read_bytes())
refuted = {r['id']: r for r in links['refuted_predictions']}
dex_bad = (ROOT / DEX).with_name('rejected.bin').read_bytes()
assert digest(dex_bad) == 'd506d4cdf6a06edcc64d026797f0360bfcf3ee46a66078cdca934cf54d60dfd6'
print('Linux x86-64 node #115', TARGET, 'action report', digest(raw), flush=True)
counts = Counter()
ledger = []
for wave, size, count in ((3, 269, 4), (4, 222, 42)):
    here = work / f'RE-001-node115-first-party-serde-wave{wave}-census'
    spec = importlib.util.spec_from_file_location('census', here / 'census.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    reader = VisitorReports(ROOT, here, registry, mod.WINDOW_PREFIX,
                            mod.load_node115_sections_and_rela, mod.verify_slice_table_at)
    matched = reader.repeats(path, raw, action)
    assert len(matched) == count and len(reader.active) == len(reader.mine) == size
    assert set(reader.mine) == set(reader.active)
    print('wave', wave, 'owners', size, 'reports', len(matched), flush=True)
    if wave == 3:
        fdes = {r['start']: (r['end'], r['fde']) for r in fde_extents(reader.image)[1] if r['section'] == '.text'}
        for callee in (0x17fbab0, 0x2cf1270, 0x2f7fe00, 0x45a8ef0, 0x47d2c90,
                       0x17fbba0, 0x2f7fef0, 0x47d2d80):
            end, fde = fdes[callee]
            code = reader.read('.text', callee, end-callee)
            offsets = {132: (42, 103), 139: (41, 117)}[len(code)]
            literals = [destination(callee, code, o+3) for o in offsets]
            kind = reader.error_kind(callee)
            assert (kind, literals) in ((b'field', [0x444c91, 0x443106]), (b'variant', [0x43fdff, 0x4365be]))
            print('HELPER', hex(callee), hex(end), 'FDE', hex(fde), kind.decode(), *(hex(x) for x in literals), flush=True)
    # New candidates must still treat all other reports as occupied.
    generation = set(mod.collect_peer_intervals(generating=True))
    for index in sorted(matched):
        r = action['records'][index]
        key = start, end = r['start'], r['end']
        live = reader.active[key]
        assert key in generation and fdes[start][0] == end
        assert [w['id'] for w in registry['windows'] if w['target'] == 'node115'
                and w['start'] < end and w['end'] > start] == [live['id']]
        own, body, target = reader.owner(key)
        i, _ = reader.mine[key]
        fields = action['models'][r['model']]['fields']
        at, = [f['offset'] for f in fields if f.get('role', '').endswith('::unknown_field')]
        actual = destination(start, target, at)
        assert actual in fdes and reader.error_kind(actual) == b'field'
        choice = check_choice(reader, live, own, target, at, actual)
        counts[choice] += 1
        placement, link = reader.direct[live['evidence']][live['id']]
        offset = link['source_offset']
        placed = reader.pinned(live['source']['path'])[offset:offset+len(body)]
        after = compare(placed, target, link['relocations'])
        if link['relocations']:
            assert len(link['relocations']) == 1 and link['relocations'][0]['offset'] in (41, 80)
            assert not after['raw_equal'] and after['raw_difference_offsets']
            print('PARTIAL', hex(start), 'remaining differences', after['raw_difference_offsets'], flush=True)
            counts['partial'] += 1
        else:
            assert placed == target
            counts['raw'] += 1
        if 'caller' in r:
            caller = r['caller']
            code = reader.read('.text', caller, fdes[caller][0]-caller)
            calls = [caller+off for off, byte in enumerate(code[:-4])
                     if byte == 0xe8 and destination(caller, code, off+1) == start]
            assert len(calls) == 2
            print('CALLS', hex(caller), *(hex(c) for c in calls), 'to', hex(start), flush=True)
        print(i, hex(start), hex(end), 'FDE', hex(fdes[start][1]), 'action', index, 'model', r['model'],
              'table', hex(own['table_va']), 'E8', hex(start+at-1), 'to', hex(actual), choice,
              'raw', r['raw_equal'], after['raw_equal_bytes'], 'of', len(body), flush=True)
        ledger.append((wave, i, live['id'], hex(start), hex(end), hex(fdes[start][1]), index, r['model'],
                       hex(own['table_va']), hex(actual), choice, placement, live['evidence'],
                       digest(body), digest(placed), digest(target)))
    reject(reader, min(matched))
    del reader
print('outcomes', dict(counts), flush=True)
assert counts == {'dex': 2, 'original': 14, 'kind-corrected': 19, 'stand-in-replaced': 11,
                  'raw': 40, 'partial': 6}
data = ''.join('\t'.join(map(str, row))+'\n' for row in ledger).encode()
print('ledger SHA-256', digest(data), flush=True)
assert digest(data) == 'e6387bd6ba4856b130f3e12df6427f4532faa197cd0444efcfcbbef6ce6b7ed5'
if len(sys.argv) == 2:
    Path(sys.argv[1]).write_bytes(data)
