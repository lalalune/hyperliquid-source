"""Static #115 UniqueKeyState and paired VecDeque cleanup comparison."""
import csv
import hashlib
import json
from pathlib import Path
import struct
import sys

sys.path.insert(0, 'tools')
import unwind_compare_115 as u

def _strict_object_pairs_264_2334(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key: %r" % (key,))
        obj[key] = value
    return obj



if not __debug__:
    raise RuntimeError('checks require assertions')
rows = ['start\twindow\tresult\tcgu\tcode_bytes\tliteral_bytes\tfde_va\tfde_bytes\tlsda_va\tdecoded_bytes\tspan_bytes\tsites']
root = Path(sys.argv[1]) / 'build/x86_64-unknown-linux-gnu/release/deps'
target = u.load_target()
assert u.SHA256 == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
print('RE-001 #11364 node115', u.SHA256)
hdr = target.secs['.eh_frame_hdr']
base = hdr['address']
off = hdr['offset']
assert target.data[off:off+4] == bytes.fromhex('011b033b')
count = struct.unpack_from('<I', target.data, off+8)[0]
assert count == len(target.fdes)
tables = sorted(set(f['lsda'] for f in target.fdes.values() if f['lsda']))
following = dict(zip(tables, tables[1:]))
registry = {r['start']: r for r in json.load(open('research/catalogue/byte-coverage.json'), object_pairs_hook=_strict_object_pairs_264_2334)['windows']}
prior = set()
for packet in ['RE-002-node115-unwind-comparison', 'RE-002-i11364-build-variants']:
    with open('research/work-items/'+packet+'/results.tsv') as stream:
        prior.update(int(r['start'],16) for r in csv.DictReader(stream, delimiter='\t'))


def flip(blob, at):
    return blob[:at] + bytes([blob[at] ^ 1]) + blob[at+1:]


def compare(unit, tag, size, restricted=None):
    path, = root.glob(f'alt_state_decode_bin-*.alt_state_decode-*.alt_state_decode.*-cgu.{unit}.rcgu.o.rcgu.o')
    obj = u.Object(path.read_bytes())
    (names, i, start, n), = [r for r in obj.functions() if r[3] == size
                              and tag in r[0][0] and 'VoteGlobalAction' in r[0][0]]
    assert start == 0
    body, fields = obj.body(i, start, n)
    rel = obj.relocations(i)
    assert all(kind in (4, 9) and add == -4 for kind, _, add in rel.values())
    assert fields == tuple((at,4) for at in sorted(rel))
    frame = obj.frame(i, start)
    eh, pos, end, _, _ = obj._sites[i,start]
    sec, at = obj.place(obj.relocations(eh)[pos+17])
    assert at == 0 and not obj.relocations(sec)
    table = obj.section(sec)
    assert table.startswith(frame['lsda']) and frame['personality'] == 'rust_eh_personality'
    print('CGU', unit, names[0])
    print('body', hashlib.sha256(body).hexdigest(), 'reloc(offset,kind)', [(p,rel[p][0]) for p,w in fields])
    print('FDE', obj.section(eh)[pos:end].hex(), 'normalized CIE', frame['cie'].hex())
    print('LSDA', table.hex(), 'parsed', len(frame['lsda']), frame['sites'], frame['filters'])
    print('start FDE LSDA hdr-index raw-code-diffs raw-FDE-diffs referents-in-field-order')
    hits = {}
    rejected = 0
    for index, (a,f) in enumerate(sorted(target.fdes.items())):
        if f['end']-a != n or (restricted is not None and a not in restricted):
            continue
        code = target.body(a,n)
        if not u.same_code(body,fields,code):
            rejected += 1
            continue
        w = registry[a]
        assert w['relocation_qualified'] and w['end'] == a+n and a not in prior
        assert hashlib.sha256(code).hexdigest() == w['target_body_sha256']
        want = target.frame(a)
        assert not u.differences(frame,want) and frame['range'] == n
        assert frame['sites'] == want['sites'] and frame['filters'] == want['filters']
        assert struct.unpack_from('<ii',target.data,off+12+8*index) == (a-base,f['fde']-base)
        raw = target._record_bytes(f['fde'])
        assert len(raw) == end-pos
        v = f['lsda']
        assert following[v]-v == len(table)
        t = target._offset('.gcc_except_table',v)
        span = target.data[t:t+len(table)]
        assert span == table
        refs = tuple(a+p+4+struct.unpack_from('<i',code,p)[0] for p,w in fields)
        assert all(dest in target.fdes or dest == 0x63f0a50 for (p,w),dest in zip(fields,refs) if rel[p][0]==4)
        rows.append(f'{a:x}\t{w["id"]}\tequal\t{unit}\t{n}\t{n-4*len(fields)}\t{f["fde"]:x}\t{end-pos}\t{v:x}\t{len(frame["lsda"])}\t{len(span)}\t{len(frame["sites"])}')
        hits[a] = refs
        print(f'{a:x} {f["fde"]:x} {v:x} {index}', sum(x!=y for x,y in zip(code,body)),
              sum(x!=y for x,y in zip(raw,obj.section(eh)[pos:end])), *(f'{x:x}' for x in refs))
        assert not u.same_code(body,fields,flip(code,0))
        assert not u.same_code(body,fields,code[:-1])
        assert u.same_code(body,fields,flip(code,fields[0][0]))
    # Parse each mutated source object afresh.
    print('bound',len(hits),'other same-size rejected',rejected)
    assert hits
    for at, field in [(obj.sh[eh][4]+pos+12,'range'),(obj.sh[eh][4]+pos+21,'cfa'),
                      (obj.sh[sec][4]+5,'lsda'), (obj.sh[sec][4]+len(table)-1,None)]:
        bad = u.Object(flip(obj.data,at))
        delta = u.differences(bad.frame(i,start),want)
        if field:
            assert field in delta
        else:
            assert not delta and bad.section(sec) != span
        print('corrupt',field or 'last-byte','shared',delta,'full-table-diff',bad.section(sec)!=span)
    return hits


states = compare('00','UniqueKeyState',276)
assert len(states) == 18
pairs = [(r[1],r[3]) for r in states.values()]
assert set(pairs) == {(0x24fd190,0x247fd40),(0x585dd60,0x5253790)}
for pair in sorted(set(pairs)):
    print('deque/iterator',*map(hex,pair),pairs.count(pair))
deques = compare('06','VecDeque',406,{r[1] for r in states.values()})
assert len(deques) == 2
print('PASS all 20: literal code + range/CFA/CIE/personality + decoded and full LSDA + header index')

shared = [a for a,r in states.items() if r[0] == deques[r[1]][0]]
assert shared == [0x24afea0,0x57dd370]
print('state and deque first call share destination:', *map(hex,shared))
Path(sys.argv[1], 'candidates.tsv').write_text('\n'.join(rows)+'\n')
