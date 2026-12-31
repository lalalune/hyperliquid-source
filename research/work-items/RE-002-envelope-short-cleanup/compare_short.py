"""Disambiguate the two sends by following the exact cleanup symbol in each object."""
from collections import defaultdict
from contextlib import ExitStack
import json
from pathlib import Path
import sys

from elftools.elf.elffile import ELFFile

sys.path.insert(0, 'research/work-items/RE-002-tokio-hyper-envelope')
from compare_queue import SHA, SEND, TWIN, callers, controls, digest, inspect, location, compare, read

HERE = Path(__file__).resolve().parent
PROBE = Path('research/work-items/RE-002-tokio-hyper-envelope')


def prior(row):
    path = Path('research/work-items/RE-002-i3929-harness-same-extent-wave3')
    record = json.loads((path/'census.json').read_bytes())['records'][16]
    assert record['start'] == TWIN and record['target_body_sha256'] == row['target_body_sha256']
    pos = record['source_offset']
    b = (path/'bodies.bin').read_bytes()[pos:pos+618]
    assert digest(b) == record['source_body_sha256']
    trial = compare(b, read(TWIN, 618, '.text'), record['relocations'])
    assert trial['non_relocation_difference_offsets'] == [527, 528, 529, 530, 531, 532, 533, 535]
    return trial


def build(rep):
    base = Path('work/tokio-envelope-115')
    for name in ('https.rs', 'hdriver.rs'):
        assert (base/'src'/name).read_bytes() == (PROBE/name).read_bytes()
    funcs, objects = defaultdict(list), {}
    with ExitStack() as stack:
        for p in sorted((base/rep/'17').glob('driver.stream.*.rcgu.o')):
            e = ELFFile(stack.enter_context(p.open('rb')))
            for s in e.get_section_by_name('.symtab').iter_symbols():
                if not s['st_size']:
                    continue
                if s['st_info']['type'] == 'STT_FUNC':
                    funcs[s.name].append((e, s))
                elif s.name.startswith('anon.'):
                    objects[s.name] = e, s
        send, = [pair for k, pairs in funcs.items() if k.startswith('_ZN5tokio4sync4mpsc4chan15Tx')
                 and '4send17h' in k for pair in pairs]
        body, row = inspect(*send, TWIN)
        assert row['relocation_qualified'] and row['lsda']
        assert body == (PROBE/'bodies.bin').read_bytes()[:618]
        row.update(source_offset=0, controls=controls(row, body), callers=callers(TWIN))
        refs = {f['offset']: f for f in row['relocations']}
        row['location'] = location(objects, refs[579])
        assert row['location']['target_va'] == 0x6409380
        edge = refs[600]
        assert edge['kind'] == 4 and edge['destination'] == '0x16f1eb0'
        assert 'drop_in_place$LT$hyper..client..dispatch..Envelope' in edge['symbol']
        helper, = funcs[edge['symbol']]
        cleanup, child = inspect(*helper, 0x16f1eb0)
        assert len(cleanup) == 101 and child['relocation_qualified']
        child['controls'] = controls(child, cleanup)
        _, other = inspect(*send, SEND)
        assert other['relocation_qualified'] and other['relocations'][5]['destination'] == '0x14d4620'
        _, bad = inspect(*helper, 0x14d4620)
        assert bad['extent_mismatch'] and bad['end']-bad['start'] == 142
        sizes = sorted({s['st_size'] for k, pairs in funcs.items()
                        if 'drop_in_place$LT$hyper..client..dispatch..Envelope' in k for _, s in pairs})
        assert 101 in sizes and 142 in sizes
        return dict(target_sha256=SHA, records=[row], helper=child, alternate=other,
                    rejected=bad, cleanup_extents=sizes, previous=prior(row)), body, cleanup


def main():
    doc, body, cleanup = build('a')
    assert (doc, body, cleanup) == build('b')
    prev = json.loads((PROBE/'records.json').read_bytes())
    assert prev['held']['helper']['extent_mismatch']
    assert prev['held']['source_body_sha256'] == digest(body)
    assert prev['records'][0]['helper']['relocation_qualified']
    print('Linux x86-64 node #115', SHA)
    print('two builds, 17 library units', digest(body), 'cleanup sizes', doc['cleanup_extents'])
    for r in [doc['records'][0], doc['helper'], doc['rejected']]:
        print(hex(r['start']), r['source_length'], r['end']-r['start'], r.get('raw_equal_bytes'),
              r.get('relocation_qualified'), r.get('controls'))
    for name, data in [('send.bin', body), ('drop.bin', cleanup),
                       ('records.json', (json.dumps(doc, indent=1, sort_keys=True)+'\n').encode())]:
        if sys.argv[1:] == ['--write']:
            (HERE/name).write_bytes(data)
        else:
            assert not sys.argv[1:] and (HERE/name).read_bytes() == data


if __name__ == '__main__':
    main()
