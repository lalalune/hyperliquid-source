"""#115: reconcile remaining cleanup edges with two builds of the p05 reader probe."""
import csv
import json
from collections import defaultdict
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ITEMS = HERE.parent
sys.path.insert(0,str(ITEMS/'RE-001-node115-staking-validator-set-json'))
from replay import base, frame, frames, referent, resolve, sha
from hip3 import compare
import closure

OLD = ITEMS/'RE-001-node115-evm-broadcaster/inventory.tsv'
SCOPES = {
    'staking': [0x1da55e0,0x302bb60,0x302d670,0x302f100,0x3f3e810,0x3f41c10],
    'bridge': [0x34a8530,0x34a8de0,0x34abab0,0x34ac730,0x3653a80,0x3d60780,0x3d64a10],
    'l1-shared': [0x34ae5d0,0x452ded0,0x45305c0],
    'dex-registry': [0x5b0f1b0],
    'info-api': [0x5b121d0],
}
SCOPE = {a:c for c,addresses in SCOPES.items() for a in addresses}


BRIDGE = [(0x3d64a10,0x3d56900,0x34a6ad0),(0x3d60780,0x3d57190,0x34a76d0)]


def matches(t,label):
    scope = set(SCOPE) | {a for _,child,twin in BRIDGE for a in [child,twin]}
    lengths = {t.fde[a]-a for a in scope}
    index = defaultdict(list)
    for a in scope:
        index[t.fde[a]-a].append(a)
    found = defaultdict(list)
    for path in base.objects(Path('work')/label/'release/deps','p05_json'):
        obj = base.Obj(path)
        for f in obj.funcs:
            body = f[1]
            if len(body) not in lengths or any(k not in (2,4,9) for _,k,_,_ in f[2]):
                continue
            rel = base.rows_for(f)
            for a in index[len(body)]:
                native = t.read(a,len(body))
                if body[:3] != native[:3]:
                    continue
                if base.byte_progress.compare(body,native,rel)['relocation_qualified']:
                    if compare(t,a,(obj,f))['result'] == 'qualified':
                        found[a].append((obj,f))
    if not (found.keys() == scope):
        raise AssertionError()
    return found


def callers(t,g,a,row):
    parents = g.referrers(a)
    if not (len(parents) == int(row['referrers'])):
        raise AssertionError()
    refs = []
    for f in sorted(parents):
        direct = [(k,pc) for b,k,pc in g.sites[f] if b == a]
        if not (direct):
            raise AssertionError()
        for kind,pc in direct:
            op = t.read(pc,2)
            if op[0] == 15:
                if not (kind == 'jump' and op[1] in (129,133)):
                    raise AssertionError()
                offset = 2
            else:
                if not ((op[0],kind) in ((232,'call'),(233,'jump'))):
                    raise AssertionError()
                offset = 1
            if not (resolve(t,pc+offset) == a != resolve(t,pc+offset+1)):
                raise AssertionError()
            refs.append([hex(f),hex(pc),kind,t.read(pc,4+offset).hex()])
    steps = row['predecessors'].split('>')
    chain = [(s[0],int(s[1:],16)) for s in steps]+[('f',a)]
    if not (all(y in g.edges[x] for x,y in zip(chain,chain[1:]))):
        raise AssertionError()
    return refs


def bindings(t,details,windows):
    by = {int(r['start'],16):r for r in details}
    offsets = {w['start']:w['offset'] for w in windows}
    nested = []
    for a,r in by.items():
        for off,k,sym,b,resolved,op in r['fields']:
            child = int(resolved,16)
            if child in by:
                if not (k == 4 and sym in by[child]['aliases'][1]):
                    raise AssertionError()
                if not (any(int(parent,16)==a and int(pc,16)==a+off-1
                           for parent,pc,_,_ in by[child]['callers'])):
                    raise AssertionError()
                nested.append([hex(a),off,resolved])
    if not (len(nested) == 4):
        raise AssertionError()
    pairs = []
    for a,b,field,x,y in [(0x302bb60,0x3f3e810,428,0x300c7e0,0x3f273a0),
                          (0x302f100,0x3f41c10,689,0x30087b0,0x3f22fa0),
                          (0x5b0f1b0,0x5b121d0,399,0x5b28c30,0x5b0bcd0)]:
        if not (offsets[a] == offsets[b]):
            raise AssertionError()
        (left,right), = [(u,v) for u,v in zip(by[a]['fields'],by[b]['fields'],strict=True)
                         if u[4] != v[4]]
        if not (left[0] == right[0] == field):
            raise AssertionError()
        if not (left[4] == hex(x) and right[4] == hex(y)):
            raise AssertionError()
        length = t.fde[a]-a
        if not (t.fde[b]-b == length):
            raise AssertionError()
        # Redirect the cleanup to its sibling. Ordinary normalization cannot detect it.
        body = t.read(a,length)
        redirected = body[:field]+(y-a-field-4).to_bytes(4,'little',signed=True)+body[field+4:]
        w, = [w for w in windows if w['start']==a]
        if not (base.byte_progress.compare(body,redirected,w['relocations'])['relocation_qualified']):
            raise AssertionError()
        if not (resolve(t,a+field) == x != y == resolve(t,b+field)):
            raise AssertionError()
        if not (a+field+4+int.from_bytes(redirected[field:field+4],'little',signed=True) == y):
            raise AssertionError()
        pairs.append([hex(a),hex(b),field,hex(x),hex(y)])
    return dict(nested=nested,pairs=pairs)


def bridge(t,g,details,first,second):
    proof = []
    for parent,child,twin in BRIDGE:
        if not (g.referrers(child) == {parent}):
            raise AssertionError()
        row, = [r for r in details if int(r['start'],16) == parent]
        fields = [f for f in row['fields'] if int(f[4],16)==child]
        if not (fields and len({f[2] for f in fields}) == 1):
            raise AssertionError()
        symbol = fields[0][2]
        if not (symbol.startswith('core::ptr::drop_in_place')):
            raise AssertionError()
        item = dict(parent=hex(parent),fields=fields,children=[])
        for a in (child,twin):
            pairs = [(o,f) for o,f in second[a] if base.demangle([f[0]])[0]==symbol]
            if not (pairs and t.fde[a] == a+204):
                raise AssertionError()
            obj,f = pairs[0]
            if not (any(fn[1]==f[1] for _,fn in first[a])):
                raise AssertionError()
            result = compare(t,a,(obj,f))
            if not (result['result'] == 'qualified'):
                raise AssertionError()
            result['fields'] = base.rows_for(f)
            result['targets'] = [hex(resolve(t,a+x)-4-d) for x,k,s,d in f[2]]
            item['children'].append(result)
        x,y = item['children']
        if not (x['targets']==y['targets'] and x['target_sha256'] != y['target_sha256']):
            raise AssertionError()
        proof.append(item)
    return proof


def run():
    if not __debug__:
        raise RuntimeError('requires assertions')
    t = base.Target()
    first,second = matches(t,'p05a13'),matches(t,'p05b13')
    programs = frames.read('artifacts/node/115/hl-node',{a:t.fde[a]-a for a in SCOPE})
    with OLD.open() as stream:
        rows = {int(r['start'],16):r for r in csv.DictReader(stream,delimiter='\t')}
    g = closure.Graph(t.raw,'--cache' in sys.argv)
    windows,details,pool,offsets = [],[],b'',{}
    for a,c in sorted(SCOPE.items()):
        row = rows[a]
        if not (row['witness_owner'] == c and row['proposal'] == '-' and row['comparison'] == 'open'):
            raise AssertionError()
        refs = callers(t,g,a,row)
        (obj,f) = second[a][0]
        name = base.demangle([f[0]])[0]
        if name.startswith('core::ptr::drop_in_place'):
            dep = 'rust-core'
        else:
            if not (name.startswith('<alloc::') and ('::drop::Drop>::drop' in name or
                   (a == 0x3653a80 and '::DedupSortedIter' in name and name.endswith('::Iterator>::next')))):
                raise AssertionError()
            dep = 'rust-alloc'
        body,rel = f[1],base.rows_for(f)
        target = t.read(a,len(body))
        if not (int(row['end'],16) == t.fde[a] == g.end[a] == a+len(body)):
            raise AssertionError()
        if not (a+1 not in t.fde and a-1 not in t.fde):
            raise AssertionError()
        result = base.byte_progress.compare(body,target,rel)
        if not (result['relocation_qualified'] and not result['raw_equal']):
            raise AssertionError()
        def shape(fn):
            return [(off,k,d) for off,k,_,d in fn[2]]
        if not (all(fn[1]==body and shape(fn)==shape(f) for _,fn in first[a]+second[a])):
            raise AssertionError()
        if not (frame(first[a][0]) == frame((obj,f)) == programs[a]):
            raise AssertionError()
        if not (not base.byte_progress.compare(body,t.read(a+1,len(body)),rel)['relocation_qualified']):
            raise AssertionError()
        unmasked = set(range(len(body)))-{off+i for off,_,_,_ in f[2] for i in range(4)}
        for off in [min(unmasked),max(unmasked)]:
            changed = bytearray(target)
            changed[off] ^= 1
            if not (not base.byte_progress.compare(body,bytes(changed),rel)['relocation_qualified']):
                raise AssertionError()
        fields = []
        for off,k,s,d in f[2]:
            if not (d == -4):
                raise AssertionError()
            b = resolve(t,a+off)
            resolved = t.rel.get(b,b)
            op = target[off-2:off]
            if k == 4:
                if not (op[-1] in (232,233) and (b in t.fde or b == 0x63f0a50)):
                    raise AssertionError()
            if k == 9:
                if not (resolved in t.fde):
                    raise AssertionError()
            fields.append([off,k,referent(obj,s),hex(b),hex(resolved),op.hex()])
        off = f[2][0][0]
        changed = bytearray(target)
        changed[off] ^= 1
        if not (base.byte_progress.compare(body,bytes(changed),rel)['relocation_qualified']):
            raise AssertionError()
        if not (a+off+4+int.from_bytes(changed[off:off+4],'little',signed=True) != resolve(t,a+off)):
            raise AssertionError()
        if body not in offsets:
            offsets[body] = len(pool)
            pool += body
        windows.append(dict(start=a,end=t.fde[a],component=c,dependency=dep,symbol=name,
                            offset=offsets[body],body_sha256=sha(body),target_body_sha256=sha(target),
                            raw_equal_bytes=result['raw_equal_bytes'],relocations=rel))
        details.append(dict(start=hex(a),callers=refs,predecessors=row['predecessors'],
                            extended=row['extended'],near=row['near'],fields=fields,comparison=result,
                            qualified=compare(t,a,(obj,f)),frame=programs[a],
                            aliases=[base.demangle([ff[0] for _,ff in pairs]) for pairs in (first[a],second[a])]))
        print(hex(a),len(body),len(refs),result['raw_equal_bytes'],result['non_relocation_bytes'],len(first[a]),len(second[a]))
    doc = dict(bridge_context=bridge(t,g,details,first,second),bindings=bindings(t,details,windows),target_sha256=base.SHA,inventory_sha256=sha(OLD.read_bytes()),crate='p05_json',
               windows=windows,details=details,windows_total=len(windows),source_bodies=len(offsets),
               bytes_total=sum(w['end']-w['start'] for w in windows),
               raw_equal_bytes=sum(w['raw_equal_bytes'] for w in windows))
    print(len(windows),len(offsets),doc['bytes_total'],doc['raw_equal_bytes'])
    for name,data in [('census.json',(json.dumps(doc,indent=1,sort_keys=True)+'\n').encode()),('bodies.bin',pool)]:
        if '--write' in sys.argv:
            (HERE/name).write_bytes(data)
        if not ((HERE/name).read_bytes() == data):
            raise AssertionError()
    base.HERE = HERE
    base.verify()


if __name__=='__main__':
    run()
