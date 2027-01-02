#!/usr/bin/env python3
"""RE-009 / #3910. Bounded transaction setter check. No assignment or registry updates."""
from argparse import ArgumentParser
from collections import defaultdict
from copy import deepcopy
import csv
from itertools import permutations
import json
from pathlib import Path
import sys

import capstone as cs

HERE = Path(__file__).resolve().parent
ap = ArgumentParser(description=__doc__, allow_abbrev=False)
ap.add_argument('--root',type=Path,default=HERE.parents[2])
ap.add_argument('--export',type=Path,help='write a fresh report outside this packet')
args = ap.parse_args()
root = args.root.resolve()
sys.path.insert(0,str(root/'tools'))
from link import encode, read_rows
from sweep import digest, pairs, rank, require, shape, TYPES
from flow import analyze, continuation, identity, ops, reachable, state_graph
from image import HIDE, ONCE, SHA, Static, classify, runtime


def read(name):
    return json.loads((HERE/name).read_bytes())


def checks(name):
    with (HERE/name).open() as f:
        return list(csv.DictReader(f,delimiter='\t'))


def rejected(description,reason,fn):
    try:
        fn()
    except ValueError as exc:
        require(str(exc)==reason, 'unexpected reason '+str(exc))
        print('REJECT',description,reason)
        return
    raise ValueError('accepted '+description)


def source_controls(samples,actual_shape):
    rows = read_rows(HERE/'trials.tsv')
    order = set(''.join(i) for i in permutations('01234'))
    require(all({row[j] for row in rows}==order for j in range(4)),'120 order classes')
    require(len({row[4] for row in rows})==1 and len({row[5] for row in rows})==len(rows),
            'object diversity')
    require(all(shape(t,v)==s for _,t,v,s,_,_ in rows),'rank projection')
    groups = defaultdict(list)
    for a,b in pairs(rows):
        groups[rows[a][3]].append((a,b))
    require(set(groups)==order,'five-way disagreements')
    def compare_links(path,eligible):
        seen,miss = set(),{}
        for r in checks(path):
            key = r['shape']
            a,b = int(r['a']),int(r['b'])
            require(key not in seen and (a,b)==eligible[key][0],'documented pair selection')
            seen.add(key)
            require(r['pie_a']!=r['pie_b'],'different executable builds')
            for seed,side in ((a,'a'),(b,'b')):
                if str(seed) in samples:
                    q = samples[str(seed)]
                    require(q['observation_sha256']==r['scope_'+side] and
                            q['artifact_sha256']==r['pie_'+side],'link evidence')
            if r['scope_a']!=r['scope_b']:
                miss[key]=(a,b)
        require(seen==set(eligible),'link coverage')
        return miss
    miss = compare_links('pairs.tsv',groups)
    require(len(miss)==37,'retain initial failures')
    section = {int(r['trial']):int(r['shim']) for r in checks('sections.tsv')}
    require(set(section)=={i for i,r in enumerate(rows) if r[3] in miss} and
            all(section[a]!=section[b] for a,b in miss.values()),'different FnOnce sections')
    revised = defaultdict(list)
    for key in sorted(miss):
        for a,b in groups[key]:
            if section[a]==section[b]:
                revised[key].append((a,b))
    further = compare_links('second.tsv',revised)
    require(len(revised)==37 and not further,'same-section outcomes')
    print('compiler',len(rows),'distinct objects, 120 orders each, 120 disjoint pairs')
    print('link first',120-len(miss),'different',len(miss),'same-section follow-up',
          len(revised)-len(further),'different',len(further),'no pair',len(miss)-len(revised))
    family = [i for i,row in enumerate(rows) if row[3]==actual_shape]
    equivalent = defaultdict(list)
    compiler_shapes = set()
    for k,q in samples.items():
        info = q['observations']
        require(digest(encode(info))==q['observation_sha256'],'linked scope hash')
        labels = q['labels']
        require([r['kind'] for r in labels]==list(TYPES),'source order')
        by_address = {r['va']:r for r in q['sections']}
        for row in labels:
            addr = row['callee']
            v = info[str(addr)]
            require(row['vtable']==v['table'] and row['caller']+row['field']+4+
                    int.from_bytes(bytes.fromhex(row['call_bytes'])[1:],'little',signed=True)==addr,
                    'linked constructor')
            if k=='v0':
                require(row['kind'] in row['name'] and row['kind'] in by_address[addr]['name'],
                        'v0 type evidence')
        for rec in q['sections']:
            v = info[str(rec['va'])]
            a = bytearray.fromhex(v['raw'])
            for off,kind,add,name in rec['refs']:
                a[off:off+4] = bytes(4)
            require(a.hex()==rec['raw'] and v['cie_raw']==rec['cie'] and
                    bytes.fromhex(v['physical'])[16:].hex()==rec['cfa'],'compiler and linked methods')
            compiler_shapes.add((rec['role'],rec['raw'],rec['cie'],rec['cfa']))
        if k=='v0':
            continue
        i = int(k)
        require(rows[i][5]==q['object_sha256'] and
                tuple(rank([x[t] for x in labels]) for t in ['caller','callee','vtable'])==rows[i][:3],
                'sections and linked order')
        if i in family:
            equivalent[q['observation_sha256']].append(i)
    require(len(compiler_shapes)==2 and sum(map(len,equivalent.values()))==len(family)==6,
            'two compiler classes')
    same = max(equivalent.values(),key=len)
    identical = [(a,b) for a,b in groups[actual_shape] if a in same and b in same]
    require(len(same)==5 and len(identical)==4 and all(samples[str(a)]['observations']==
            samples[str(b)]['observations'] for a,b in identical),'full linked observations')
    print('rank',actual_shape,'trials',family,'same full observations',sorted(same),
          'disjoint pairs',identical)
    return dict(first_disagreements=sorted(miss),post_link_disagreements=sorted(further),
                missing_same_section=sorted(set(miss)-set(revised)),all_orders=120,objects=len(rows),
                scope_shape=actual_shape,matching_trials=family,identical=sorted(same),
                disjoint_pairs=identical)


def permutations_check(cohort,proof,cleanup):
    # Separate the event relation from identity witnesses. CFI, both
    # callbacks, and the non-address fields were checked in image.py.
    wrappers = cohort['wrappers']
    states = proof['states']
    observed = {}
    for row in wrappers:
        abstract = dict(callbacks=row['callbacks'], once=row['references'][64],
                        location=row['references'][55], cfa=row['unwind']['cfa'],
                        states=states,exchanges=proof['exchanges'],retries=proof['retries'])
        observed[row['start']] = digest(encode(abstract))
    physical,events = set(),set()
    for order in permutations(wrappers):
        physical.add(tuple((r['return_pc'],r['vtable'],r['unwind']['fde']) for r in order))
        events.add(tuple((off,record['pad'],record['kind'],observed[r['start']])
                         for (off,record),r in zip(cleanup.items(),order,strict=True)))
    require(len(physical)==120 and len(events)==1,'setter observable classes')
    return dict(physical=len(physical),protocol=len(events),wrapper_results=len(set(observed.values())))


def experiment(fill,samples,sysroot,controls=False):
    t = Static(root,fill)
    families = classify(t,samples['v0'])
    library = runtime(t,sysroot)
    controls_by_family = [analyze(t,g,library) for g in families]
    require(controls_by_family[0]==controls_by_family[1],'state machine agreement')
    protocol = controls_by_family[0]
    cleanup = continuation(root,t.md)
    category = permutations_check(families[0],protocol,cleanup)
    print('fill',hex(fill),'two cohorts',*[g['shape'] for g in families],
          'forced instructions',protocol['forced_instructions'],'states',len(protocol['states']),
          'exchange cases',len(protocol['exchanges']))
    print('cleanup',[(o,r['pad'],r['kind']) for o,r in cleanup.items()])
    print('permutation classes',category)
    if controls:
        test_failures(t,families[0],library,protocol,cleanup,samples['v0'])
    return dict(target=SHA,hidden=HIDE,relro=[t.lo,t.extent],families=families,protocol=protocol,
                runtime=library,compiler_cleanup=cleanup,classes=category)


def test_failures(t,group,lib,protocol,cleanup,probe):
    rejected('read caller','withheld',lambda:t.read(0x176d6c0,1))
    rejected('read caller LSDA','withheld',lambda:t.read(0x19e66c,1))
    alter = deepcopy(group)
    alter['wrappers'][0]['callbacks'][1]+=16
    rejected('changed callback','setter observable classes',lambda:permutations_check(alter,protocol,cleanup))
    records = lib['methods']['once']
    sites = records['unwind']['sites']
    code = t.body(ONCE)
    current = ops(t.md,code)
    def flipped(off):
        b = bytearray(code)
        b[off]^=1
        return ops(t.md,bytes(b))
    for k,site,why in [(0x42,0x40,'claim bit'),(0x72,0x6f,'queue bit'),(0xb5,0xb4,'wait operation'),
                       (0xce,0xcc,'EINTR'),(0xda,0xd8,'poison flag'),(0x1f0,0x1ef,'poison status'),
                       (0x203,0x202,'wake operation')]:
        rejected(why,'instruction '+hex(site),lambda:state_graph(flipped(k)))
    broken = deepcopy(sites)
    broken[1][2]+=1
    rejected('wrong landing','Once invoke',lambda:reachable(current,broken))
    cb = ops(t.md,t.body(group['callbacks'][1]['start']))
    rejected('other dispatch offset','instruction 0xf4',
             lambda:identity(flipped(0xf6),reachable(current,sites),cb))
    v = group['wrappers'][0]['vtable']
    original = t.r[v+32]
    t.r[v+32] = t.r[v+24]
    try:
        rejected('swap in shim','common methods',lambda:classify(t,probe))
    finally:
        t.r[v+32]=original
    for role in ['setter','callback']:
        s = next(q for q in probe['sections'] if q['role']==role)
        a = group['wrappers' if role=='setter' else 'callbacks'][0]['start']
        broken = dict(s,cfa=s['cfa'][:-2]+'ff')
        rejected('alter '+role+' CFI','compiler unwind',lambda:t.match(a,broken))
    sample = next(q for q in probe['observations'].values() if q['role']=='callback')
    rejected('reuse caller location','compiler Location',
             lambda:t.location(group['once']['address'],sample['location']))


def main():
    print('Linux x86-64 #115',SHA,'Capstone',cs.__version__,'Python',sys.version.split()[0])
    for line in (HERE/'INPUTS.sha256').read_text().splitlines():
        sha,path = line.split('  ')
        require(digest((root/path).read_bytes())==sha,'input '+path)
    samples,sysroot = read('links.json'),read('sysroot.json')
    result = experiment(0xcc,samples,sysroot,True)
    require(result==experiment(0x90,samples,sysroot),'redaction dependent')
    result['builds'] = source_controls(samples,result['families'][0]['shape'])
    raw = encode(result)
    if args.export:
        args.export.write_bytes(raw)
    else:
        require(raw==(HERE/'records.json').read_bytes(),'changed observations')
    print('PASS records.json',digest(raw),'five unresolved fields, no mask or ownership change')


if __name__=='__main__':
    main()
