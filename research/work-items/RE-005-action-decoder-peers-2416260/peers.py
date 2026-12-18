"""RE-005 #3912. Use the other in-lane Rust callers, including duplicate CGU matches."""
import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent/'RE-005-action-vote-cleanup-18952d0'))
from cleanup import LINKS, ROOT, ROWS, compare, digest, encode, link, original, require, rust, scope
from place import SUBJECTS, section


def priors():
    selected = {a:(rust.HERE, r) for a,r in SUBJECTS.items()}
    for folder in [LINKS, HERE.parent/'RE-005-action-expected-180f630',
                   HERE.parent/'RE-005-action-vote-cleanup-18952d0']:
        doc = json.loads((folder/'comparison.json').read_bytes())
        require(doc['target_sha256'] == rust.SHA, 'different target')
        for r in doc['records']:
            a = r['start']
            prev = selected[a][1]
            require(prev['source_body_sha256'] == r['prior_sha256'] and prev['end'] == r['end'],
                    'broken source chain')
            selected[a] = folder,r
    return selected


PRIOR = priors()
FIELDS = {(a,f['offset']):f for a,(_,r) in PRIOR.items() for f in r['relocations']
          if f['kind'] in (4,9) and f['addend'] == -4}
INDEX = defaultdict(list)
for va,row in ROWS.items():
    INDEX[row['symbol'], original(row)].append(va)


def collect(directory, binary):
    # One executable at a time. Retain every matching occurrence, even when
    # two input units both emit a section with the same fixed bytes.
    files = {}
    constants = {}
    for path in sorted((directory/rust.TRIPLE/'release/deps').glob(binary+'-*.o')):
        if path.read_bytes()[:4] == b'\x7fELF':
            files[path], data = rust.read_object(path)
            constants.update(data)
    edges = defaultdict(set)
    for path, funcs in files.items():
        bindings = None
        for name, code, fields in funcs:
            for a in INDEX.get((rust.short(name),code),()):
                r = ROWS[a]
                if [f for f,_ in fields] != r['relocations']:
                    continue
                refs = []
                for f,(k,v) in fields:
                    if k == 'symbol' and f['kind'] == 2 and v in constants:
                        k,v = constants[v](f['addend'])
                    refs.append([k,rust.short(v) if k == 'symbol' else v])
                if refs != r['refers']:
                    continue
                if bindings is None:
                    bindings = scope(path)
                for f,(k,v) in fields:
                    if k != 'symbol' or f['kind'] not in (4,9) or f['addend'] != -4:
                        continue
                    if bindings[v] in ({0},{1}):
                        local = path.name if bindings[v] == {0} else ''
                        edges[local,f['kind'],v].add((a,f['offset']))
    for key,sites in sorted(edges.items()):
        if sites & FIELDS.keys():
            yield [int(directory.name),binary,*key],tuple(sorted(sites))


def extract(directories):
    require([int(d.name) for d in directories] == list(rust.UNITS), 'build order')
    groups = defaultdict(list)
    for directory in directories:
        for binary in ('direct','alt_action_harness'):
            for key,sites in collect(directory,binary):
                groups[sites].append(key)
    return dict(target_sha256=rust.SHA, groups=[[keys,sites] for sites,keys in groups.items()])


def predict(image, doc):
    require(doc['target_sha256'] == rust.SHA, 'object target')
    roles = defaultdict(list)
    groups = []
    for i,(keys,sites) in enumerate(doc['groups']):
        pairs = set()
        kind, = {key[3] for key in keys}
        sym, = {rust.short(key[4]) for key in keys}
        for a,o in sites:
            r = ROWS[a]
            (f,what), = [(f,w) for f,w in zip(r['relocations'],r['refers'],strict=True)
                         if f['offset'] == o]
            require(f['kind'] == kind and f['width'] == 4 and f['addend'] == -4
                    and what == ['symbol',sym], 'wrong peer field')
            pairs.add((a,o))
            if (a,o) in FIELDS:
                roles[a,o].append(i)
        groups.append(pairs)
    got,end = section(image,'.got')
    plt = [section(image,s['name']) for s in image.sections if s['name'].startswith('.plt')]
    predictions = {}
    rejected = Counter()
    for (a,o),ids in sorted(roles.items()):
        peers = set().union(*(groups[i] for i in ids))
        peers = sorted((b,j) for b,j in peers if b != a and ROWS[b]['symbol'] != ROWS[a]['symbol']
                       and ROWS[b]['source_body_sha256'] != ROWS[a]['source_body_sha256'])
        if len({ROWS[b]['source_body_sha256'] for b,_ in peers}) < 2:
            rejected['too_few'] += 1
            continue
        require(all(b+ j+4 <= a or b+j >= ROWS[a]['end'] for b,j in peers), 'subject read')
        choices = {image.operand(*p) for p in peers}
        if len(choices) != 1:
            rejected['disagreement'] += 1
            continue
        dest, = choices
        kind = FIELDS[a,o]['kind']
        if kind == 9:
            require(got <= dest <= end-8 and dest%8 == 0, 'bad slot')
        else:
            require(dest in image.ends or any(lo<=dest<hi for lo,hi in plt), 'bad direct target')
        predictions[a,o] = dict(address=dest, kind=kind, groups=ids, peers=len(peers),
                                relative=image.pointers.get(dest))
    print('inputs',len(ROWS),len(groups),'groups',len(FIELDS),'fields',len(roles),'supported',rejected)
    return predictions


def run(doc):
    image = rust.Image(rust.NODE.read_bytes())
    predictions = predict(image,doc)
    checked = {a for _,sites in doc['groups'] for a,_ in sites}
    for a in checked:
        r = ROWS[a]
        require(image.ends[a] == r['end'] and
                compare(original(r),image.body(a),r['relocations'])['relocation_qualified'] and
                all(rust.refers(image,a,f['offset'],w) is not False
                    for f,w in zip(r['relocations'],r['refers'],strict=True)), 'bad peer')
    out = bytearray()
    records, misses, placed = [], [], Counter()
    for a,(folder,r) in sorted(PRIOR.items()):
        dest = {}
        for (b,o),guess in predictions.items():
            if a != b:
                continue
            actual = image.operand(a,o)
            if actual != guess['address']:
                misses.append([a,o,actual])
                print('miss',hex(a),o,hex(guess['address']),hex(actual))
                continue
            dest[o] = guess['address']
            placed[guess['kind']] += 1
        if not dest:
            continue
        if folder == rust.HERE:
            raw = original(r)
        else:
            start = r['source_offset']
            raw = (folder/'placed.bin').read_bytes()[start:start+r['end']-a]
        require(digest(raw) == r['source_body_sha256'], 'wrong prior')
        code, record = link(image,a,raw,r['relocations'],dest)
        record.update(source_offset=len(out), prior=folder.name)
        records.append(record)
        out.extend(code)
        print(hex(a),hex(r['end']),len(dest),record['before']['raw_equal_bytes'],
              record['after']['raw_equal_bytes'],len(code),len(record['relocations']))
    summary = dict(checked=len(checked), total=len(records), size=len(out), placed=placed,
                   distinct=len({r['source_body_sha256'] for r in records}),
                   raw=sum(r['after']['raw_equal'] for r in records),
                   equal=[sum(r[k]['raw_equal_bytes'] for r in records) for k in ('before','after')],
                   residual=sum(len(r['relocations']) for r in records))
    print(rust.SHA,summary)
    return dict(target_sha256=rust.SHA,summary=summary,records=records,misses=misses,
                predictions=[[a,o,g] for (a,o),g in predictions.items()]),bytes(out)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--objects', nargs=5, type=Path)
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
