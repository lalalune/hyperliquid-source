"""RE-005 #3912. Predict sequence visitor error references from other visitors."""
import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent/'RE-005-action-vote-cleanup-18952d0'))
from cleanup import LINKS, ROOT, compare, digest, encode, link, original, require, rust, uw
from place import SUBJECTS, section

VISITORS = {a:r for a,r in SUBJECTS.items() if 0x180f630 <= a <= 0x1876720 and 'visit_seq' in r['symbol']}
UNWIND = HERE.parent/'RE-005-action-decoder-unwind-18a3bd0'


def extract(base):
    entries = json.loads((UNWIND/'objects.json').read_bytes())
    rows = {r['start']:r for r in entries if r['units'] == 24 and '.alt_action_readers-' in r['object']
            and r['start'] in VISITORS}
    name, = {r['object'] for r in rows.values()}
    deps = base/rust.TRIPLE/'release/deps'
    obj = uw.Object((deps/name).read_bytes())
    sha = digest(obj.data)
    require({r['sha256'] for r in rows.values()} == {sha}, 'unexpected unit')
    funcs = {s:(i, off, size) for names,i,off,size in obj.functions() for s in names}
    require(VISITORS.keys()-rows.keys() == {0x1874120}, 'unexpected missing visitor')
    fields, vtables, locations = {}, set(), set()
    for a in sorted(rows):
        r = VISITORS[a]
        sym = rows[a]['symbol']
        i, off, size = funcs[sym]
        require(obj.section(i)[off:off+size] == original(r), 'body mismatch')
        out = []
        for f,(k,v) in zip(r['relocations'],r['refers'],strict=True):
            if f['kind'] != 2:
                continue
            pos = f['offset']
            kind,j,add = obj.relocations(i)[pos+off]
            require((kind,add) == (2,-4), 'PC32')
            sh, start = obj.place((kind,j,add+4))
            require(not start, 'interior reference')
            if not sh:
                locations.add(obj.symbol(j))
                out.append([pos,'location'])
                continue
            raw = obj.section(sh)
            (field,(typ,t,delta)), = obj.relocations(sh).items()
            require(typ == 1 and not delta, 'bad pointer')
            if field == 24:
                require(raw == struct.pack('<4Q',0,16,8,0) and 'Expected$GT$3fmt' in obj.symbol(t),
                        'unexpected vtable')
                vtables.add((sh,raw.hex(),obj.symbol(t)))
                out.append([pos,'vtable'])
            else:
                _,_,sec,beg,_ = obj.syms[t]
                length, = struct.unpack_from('<Q',raw,8)
                text = obj.section(sec)[beg:beg+length]
                require(field == 0 and k == 'strings' and v == [text.hex()] and
                        raw == struct.pack('<2Q',0,len(text)), 'wrong expected slice')
                out.append([pos,'slice',text.hex()])
        fields[str(a)] = out
    vtable, = vtables
    location, = locations
    found = []
    for path in sorted(deps.glob('direct-*.o')):
        data = path.read_bytes()
        if data[:4] != b'\x7fELF' or location.encode() not in data:
            continue
        unit = uw.Object(data)
        for key,typ,sh,at,size in unit.syms:
            if not sh or unit.text(key) != location:
                continue
            raw = unit.section(sh)
            (offset,(kind,sym,add)), = unit.relocations(sh).items()
            require((typ,at,size,offset,kind) == (1,0,24,0,1), 'location shape')
            _,_,sec,start,_ = unit.syms[sym]
            _,n,line,col = struct.unpack('<QQII',raw)
            filename = unit.section(sec)[start+add:start+add+n]
            print("compiled location",n,line,col)
            require(filename.endswith(b'serde_core-1.0.229/src/de/value.rs') or
                    filename.endswith(b'serde_core/src/de/value.rs'), 'wrong path')
            found.append(dict(unit=path.name, sha256=digest(data), suffix='src/de/value.rs',
                              path_sha256=digest(filename), line=line, column=col))
    source, = found
    return dict(target_sha256=rust.SHA, unit=name, sha256=sha, vtable=vtable,
                location=location, source=source, fields=fields)


def run(inputs):
    image = rust.Image(rust.NODE.read_bytes())
    fields = {int(a):v for a,v in inputs['fields'].items()}
    require(inputs['target_sha256']==rust.SHA and len(fields)==33 and fields.keys()<=VISITORS.keys(),
            'wrong selection')
    data = json.loads((LINKS/'comparison.json').read_bytes())
    prior = {r['start']:r for r in data['records']}
    payload = (LINKS/'placed.bin').read_bytes()
    lo,hi = section(image,'.data.rel.ro')
    ro,end = section(image,'.rodata')
    slices = defaultdict(list)
    for p,d in image.pointers.items():
        if lo <= p <= hi-16 and ro <= d < end:
            n, = struct.unpack('<Q',image.at(p+8,8))
            if 0 < n <= min(end-d,256):
                slices[image.at(d,n).hex()].append(p)
    records, out, guesses = [], bytearray(), {}
    for a,items in sorted(fields.items()):
        # Compute the two anchors without using the subject's own operands.
        anchors = {}
        for key in ('location','vtable'):
            peers = [(b,o) for b,refs in fields.items() if b != a for o,k,*_ in refs if k==key]
            require(len({b for b,_ in peers}) == 32, 'missing peer')
            address, = {image.operand(b,o) for b,o in peers}
            anchors[key] = address
        vt = anchors['vtable']
        require(image.at(vt,24).hex() == inputs['vtable'][1][:48] and
                image.pointers[vt+24] == 0x5c4f180, 'vtable mismatch')
        p = anchors['location']
        n,line,col = struct.unpack('<QII',image.at(p+8,16))
        loc = inputs['source']
        path = image.at(image.pointers[p],n)
        require(path.endswith(loc['suffix'].encode()) and (line,col)==(loc['line'],loc['column']),
                'location mismatch')
        text, = {row[2] for row in items if row[1] == 'slice'}
        candidates = sorted(slices[text])
        require(len(candidates) == 8 and len([p for p in candidates if vt < p < vt+0x3000]) == 1,
                'different slice group')
        guesses[a] = dict(anchors=anchors, candidates=candidates)
    for a,items in sorted(fields.items()):
        guess = guesses[a]
        anchors = guess['anchors']
        addresses = dict(anchors, slice=min(p for p in guess['candidates'] if p > anchors['vtable']))
        dest = {o:addresses[k] for o,k,*_ in items}
        r = prior[a]
        start = r['source_offset']
        raw = payload[start:start+r['end']-a]
        require(digest(raw)==r['source_body_sha256'] and
                {f['offset'] for f in r['relocations'] if f['kind']==2}==set(dest), 'changed prior')
        placed, record = link(image,a,raw,r['relocations'],dest,kinds=(2,))
        record['source_offset'] = len(out)
        records.append(record)
        out.extend(placed)
        # The next descriptor has the same literal. Substituting it must fail.
        bad = bytearray(placed)
        pos = next(row[0] for row in items if row[1] == 'slice')
        struct.pack_into('<i', bad, pos, guess['candidates'][1]-a-pos-4)
        require(not compare(bad,image.body(a),record['relocations'])['relocation_qualified'],
                'wrong descriptor accepted')
    counts = Counter(k for items in fields.values() for _,k,*_ in items)
    print(inputs['source'], 'anchors', {k:hex(v) for k,v in anchors.items()})
    print(counts, len(records),len(out),[sum(r[k]['raw_equal_bytes'] for r in records)
                                      for k in ('before','after')])
    print('raw', [hex(r['start']) for r in records if r['after']['raw_equal']])
    return dict(target_sha256=rust.SHA, predictions=guesses, counts=counts, records=records), bytes(out)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--objects', type=Path)
    args = parser.parse_args()
    path = HERE/'objects.json'
    if args.objects:
        raw = encode(extract(args.objects))
        if args.write:
            path.write_bytes(raw)
        require(raw == path.read_bytes(), 'changed objects')
    print(rust.SHA, 'objects.json', digest(path.read_bytes()))
    doc, raw = run(json.loads(path.read_bytes()))
    for name, payload in [('comparison.json', encode(doc)), ('placed.bin', raw)]:
        path = HERE/name
        if args.write:
            path.write_bytes(payload)
        require(payload == path.read_bytes(), name)
        print(name, digest(payload))
