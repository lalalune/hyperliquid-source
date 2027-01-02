"""Separate all equal code shapes from those with the same linked cleanup operands."""
from collections import Counter, deque
import csv
import json
from pathlib import Path
import subprocess
import sys


def _strict_all(iterable):
    """strict-all: like all(), but an empty iterable is False, not vacuously True."""
    items = list(iterable)
    return bool(items) and all(items)


HERE = Path(__file__).resolve().parent
ITEMS = HERE.parent
sys.path.insert(0,str(ITEMS/'RE-001-node115-staking-validator-set-json'))
from replay import base, frame, frames, resolve, sha
from hip3 import compare
import closure

REV = 'feaa4e91e0a175ffaf5d32c4d01ab98973ff1d7d'
OLD = ITEMS/'RE-001-node115-staking-map-closure'
CASES = [
    (0x3cedcd0,171,8,'staking',[0x3cedcd0]),
    (0x36d42f0,202,41,'bridge',[0x36d42f0,0x3cfb7c0,0x3f312a0]),
    (0x2776b70,110,17,'info-api',[]),
    (0x1885960,327,9,'staking',[]),
]


def select(t,label):
    found = {a:[] for a,*_ in CASES}
    for path in base.objects(Path('work')/label/'release/deps','p05_json'):
        obj = base.Obj(path)
        for f in obj.funcs:
            for a,n,*_ in CASES:
                if len(f[1]) != n or 'drop_in_place' not in f[0]:
                    continue
                if compare(t,a,(obj,f))['result'] == 'qualified':
                    found[a].append((obj,f))
    return found


def destinations(t,a,f):
    out = []
    for x,k,s,d in f[2]:
        assert d == -4 and k in (4,9)
        b = resolve(t,a+x)
        dest = t.rel[b] if k == 9 else b
        assert dest in t.fde or dest == 0x63f0a50
        out.append([x,k,hex(b),hex(dest)])
    return out


def incoming(t,g,b):
    # Recover shortest paths back to instructions, including GOT and data references.
    root = ('f',b)
    paths = {root:[]}
    todo = deque([root])
    while todo:
        node = todo.popleft()
        for prev in sorted(g.into[node]):
            if prev in paths:
                continue
            paths[prev] = [node]+paths[node]
            if prev[0]=='d':
                todo.append(prev)
    out = []
    for parent in sorted(g.referrers(b)):
        path = paths['f',parent]
        first = path[0]
        sites = []
        for x,kind,pc in g.sites[parent]:
            dest = g.rel.get(x) if g.within('.got',x) else x
            if dest is None:
                continue
            if first[0]=='f' and g.func(dest)==b:
                if dest==b and t.read(pc,1)==bytes([232]):
                    assert resolve(t,pc+1)==b!=resolve(t,pc+2)
            elif not (first[0]=='d' and g.writable(dest) and g.obj(dest)==first[1]):
                continue
            sites.append([hex(pc),kind,hex(x),hex(dest)])
        assert sites
        out.append([hex(parent),sites,[k+hex(x) for k,x in path]])
    return out


def review(t,g,wins,group,pairs,other):
    a,n,count,owner,expected = group
    obj,f = pairs[0]
    assert t.fde[a]-a == n
    program = frame((obj,f))
    shape = [(x,k,d) for x,k,s,d in f[2]]
    assert other and all(fn[1]==f[1] and [(x,k,d) for x,k,s,d in fn[2]] == shape
                         for _,fn in pairs+other)
    assert frame(other[0]) == program
    names = sorted(set(base.demangle([fn[0] for _,fn in pairs])))
    assert _strict_all(name.startswith('core::ptr::drop_in_place') for name in names)
    rel = base.rows_for(f)
    ref = destinations(t,a,f)
    matches = []
    for b in t.starts:
        if t.fde[b]-b != n:
            continue
        target = t.read(b,n)
        check = base.byte_progress.compare(f[1],target,rel)
        if not check['relocation_qualified']:
            continue
        r = compare(t,b,(obj,f))
        if r['result'] != 'qualified':
            continue
        w = wins[b]
        assert w['end'] == t.fde[b] and w['target_body_sha256'] == sha(target)
        dest = destinations(t,b,f)
        callers = incoming(t,g,b)
        matches.append(dict(start=hex(b),end=hex(t.fde[b]),id=w['id'],sha256=sha(target),
                          allocation=w.get('dependency') or w['component'],fields=dest,
                          raw=check['raw_equal_bytes'],same=dest==ref,callers=callers,
                          different=check['raw_difference_offsets']))
    assert len(matches) == count
    programs = frames.read('artifacts/node/115/hl-node',{int(r['start'],16):n for r in matches})
    for r in matches:
        r['unwind'] = programs[int(r['start'],16)] == program
    assert _strict_all(r['unwind'] for r in matches)
    strict = [r for r in matches if r['same'] and r['unwind']]
    seeds = [r for r in strict if r['allocation']==owner]
    shared = [r for r in strict if r['allocation']=='rust-core']
    proposed = [int(r['start'],16) for r in seeds] if shared else []
    print(hex(a),len(matches),len(strict),Counter(r['allocation'] for r in strict),
          [hex(b) for b in proposed], len(names))
    assert sorted(proposed)==sorted(expected)
    assert len(shared)==(4 if expected else 0)
    for r in seeds:
        if n==327:
            continue
        if r['start']=='0x3cfb7c0':
            slot = 0x64774f8
            assert any(pc==['0x3c59a99','ref',hex(slot),hex(slot)]
                       for _,sites,_ in r['callers'] for pc in sites)
            assert t.read(0x3c59a99,3).hex()=='4c8d3d' and resolve(t,0x3c59a99+3)==slot
            assert t.rel[slot]==0x3cfb7c0 and t.rel[slot+24]==0x3657b40 and t.rel[slot+32]==0x36578e0
            assert t.read(slot+8,16)==bytes.fromhex('48000000000000000800000000000000')
            continue
        assert r['callers'] and all(pc[1]=='call' and int(pc[3],16)==int(r['start'],16)
                                    for _,sites,_ in r['callers'] for pc in sites)
    if n==327:
        readers = {'0x1885960':'0x182ac30','0x1d9de50':'0x1d793e0','0x485a2c0':'0x48045b0'}
        for r in matches:
            if r['start'] not in readers:
                continue
            calls = [pc for parent,sites,_ in r['callers']
                     if parent==readers[r['start']] for pc in sites]
            assert len(calls)==4 and all(pc[1]=='call' and pc[3]==r['start'] for pc in calls)
            assert _strict_all(t.read(int(pc[0],16),1)==b'\xe8' for pc in calls)
        prior = json.loads((OLD/'census.json').read_bytes())
        assert prior['target_sha256']==base.SHA and len(names)==1
        assert [3304,4,-4,names[0],'0x1d9de50',None] in prior['details'][0]['fields']
        assert t.read(0x1f0d6a7,1)==b'\xe8' and resolve(t,0x1f0c9c0+3304)==0x1d9de50
        alternate = [r for r in matches if not r['same']]
        assert len(strict)==5 and len(alternate)==4
        assert {r['start'] for r in seeds}=={'0x1885960','0x1d9de50'}
        assert {r['start'] for r in alternate if r['allocation']==owner}=={'0x485a2c0'}
        assert _strict_all(r['fields']==alternate[0]['fields'] for r in alternate)
        assert [x[0] for x,y in zip(ref,alternate[0]['fields']) if x!=y]==[89,141,247,309]
        assert Counter(r['allocation'] for r in matches)=={'node-runtime':6,'staking':3}
    elif not expected:
        assert len(strict)==1 and not shared
        assert any(r['allocation']=='rust-core' and not r['same'] for r in matches)
    body = t.read(a,n)
    assert a+1 not in t.fde and not base.byte_progress.compare(f[1],t.read(a+1,n),rel)['relocation_qualified']
    bad = bytearray(body)
    bad[0] ^= 1
    assert not base.byte_progress.compare(f[1],bytes(bad),rel)['relocation_qualified']
    x,k,_,_ = ref[0]
    corrupt = bytearray(body)
    corrupt[x] ^= 1
    assert base.byte_progress.compare(f[1],bytes(corrupt),rel)['relocation_qualified']
    assert a+x+4+int.from_bytes(corrupt[x:x+4],'little',signed=True)!=resolve(t,a+x)
    return dict(seed=hex(a),names=names,relocations=rel,frame=program,source=f[1].hex(),
                matches=matches,proposed_dependency=[hex(b) for b in proposed])


def main():
    if not __debug__:
        raise RuntimeError('requires assertions')
    t = base.Target()
    raw = subprocess.check_output(['git','show',REV+':research/catalogue/byte-coverage.json'])
    data = json.loads(raw)
    assert data['targets']['node115']['sha256']==base.SHA
    wins = {w['start']:w for w in data['windows'] if w['target']=='node115'}
    first,second = select(t,'p05a13'),select(t,'p05b13')
    g = closure.Graph(t.raw,'--cache' in sys.argv)
    result = [review(t,g,wins,c,second[c[0]],first[c[0]]) for c in CASES]
    moved = {s for r in result for s in r['proposed_dependency']}
    with (OLD/'members.tsv').open() as stream:
        rows = list(csv.DictReader(stream,delimiter='\t'))
    assert len(rows)==3610 and len(moved)==4 and moved <= {r['start'] for r in rows}
    summary = {}
    for c in closure.LANE:
        kept = [r for r in rows if r['start'] not in moved and r['proposal']==c]
        summary[c] = dict(count=len(kept),split=Counter(r['comparison'] for r in kept))
    doc = dict(target_sha256=base.SHA,catalogue=REV,catalogue_sha256=sha(raw),
               prior_sha256=sha((OLD/'members.tsv').read_bytes()),groups=result,proposal=summary)
    text = json.dumps(doc,indent=1,sort_keys=True)+'\n'
    if '--write' in sys.argv:
        (HERE/'records.json').write_text(text)
    assert (HERE/'records.json').read_text()==text


if __name__=='__main__':
    main()
