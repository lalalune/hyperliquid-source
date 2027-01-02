"""RE-001. Reconcile mapped sets with a competing-owner graph over #115."""
from collections import Counter, defaultdict
import csv
import gzip
import hashlib
import json
import re
import struct
import subprocess
import sys
from pathlib import Path

from scan import Image, TARGET, SHA, HERE, load_fdes
from ownership import component

BASE = 'c295a14cf14d0dd3c99a112faa2e4c4890becad5'
LANE = 'foundation serialization storage transport node-runtime consensus abci constants'.split()
VIEWS = dict(zip(LANE, ['001','005','009','012','012','008','009','015']))
CACHE = Path('work/eight-refs.jsonl')


def pinned(path):
    return subprocess.check_output(['git', 'show', BASE+':'+path])


def mapping(image, ends):
    mapped, entries, literals = (defaultdict(set) for _ in range(3))
    for c in LANE[:-1]:
        prefix = 'research/work-items/RE-'+VIEWS[c]+'-node115-'+c+'-mapped-inventory/'
        info = json.loads(pinned(prefix+'records.json'))
        for r in csv.DictReader(pinned(prefix+'inventory.tsv').decode().splitlines(), delimiter='\t'):
            a,b = [int(x,16) for x in list(r.values())[:2]]
            if not (ends[a] == b):
                raise AssertionError()
            mapped[a].add(c)
            if (r.get('anchor') or r.get('in_varint')=='1' or
                    c=='storage' and any(t in r['role'] for t in ['Collect sorted checkpoint','hub parent'])):
                entries[a].add(c)
        for row in info.get('subsystem_entrypoints',[]):
            entries[int(row['va'],16)].add(c)
        for key in ('core_hotstuff_checks','dec11_scope_anchor_checks','named_nonpanic_checks'):
            for row in info.get(key,{}):
                for x in re.findall(r'0x[0-9a-f]+',row):
                    if int(x,16) in ends:
                        entries[int(x,16)].add(c)
        for k in ('rodata_str_anchors','rodata_literals'):
            for row in info.get(k,[]):
                value = (row.get('literal') or row.get('ascii') or row.get('text')).encode()
                va = int(row['va'],16)
                off = image.offset(va)
                if not (image.data[off:off+len(value)]==value):
                    raise AssertionError()
                if len(value)>=12:
                    literals[va].add(c)
    constants = json.loads(pinned('research/work-items/RE-015-node115-constants-denominator/windows.json'))
    for w in constants['windows']:
        if not (ends[w['start']]==w['end']):
            raise AssertionError()
        mapped[w['start']].add('constants')
        if not w['dependency']:
            entries[w['start']].add('constants')
    for va,c in [(0x6479df0,'storage'),(0x6403308,'serialization'),(0x46a86c,'serialization'),
                 (0x4671d0,'constants'),(0x63f8788,'constants')]:
        literals[va].add(c)
    entries[0x2cd8370].add('node-runtime')
    return mapped, entries, literals


def tables(img, ends):
    # A relocated method, plausible size/alignment, and null or FDE drop.
    # Never read across an unrelocated slot or the drop of the next header.
    rel = img.relative
    headers = set()
    slots = defaultdict(set)
    for p,fn in rel.items():
        if fn not in ends or not img.within(p,'.data.rel.ro'):
            continue
        slots[fn].add(p)
        base = p-24
        if base%8 or not img.within(base,'.data.rel.ro') or p-16 in rel or p-8 in rel:
            continue
        drop,size,align = struct.unpack_from('<QQQ',img.data,img.offset(base))
        if (rel.get(base,drop) in ends or (not drop and base not in rel)) and (
                0<align<=4096 and align & (align-1)==0 and size<2**32 and size%align==0):
            headers.add(base)
    groups = defaultdict(list)
    for base in headers:
        if base in rel:
            groups[base].append(base)
        slot = base+24
        while slot not in headers and rel.get(slot) in ends and img.within(slot,'.data.rel.ro'):
            groups[base].append(slot)
            slot += 8
    return slots,groups


def graph(img,ends,literals):
    slots,groups = tables(img,ends)
    loc = img.locations()
    config = json.loads(pinned('research/components.json'))['components']
    owners = {p:component(path,config) for p,path in loc.items()}
    edges,inc,locations,paths,strings = (defaultdict(set) for _ in range(5))
    unresolved, indirect, family, strict = Counter(),Counter(),{},{}
    used = set()
    if not (hashlib.sha256(CACHE.read_bytes()).hexdigest() == (
        '90f6ab9ce04dfd9361fbd1aa3316416f9b48bbbc47bf4f7ddabb6233c29de40e')):
        raise AssertionError()
    with CACHE.open() as f:
        if not (json.loads(next(f)) == [SHA,'5.0.7']):
            raise AssertionError()
        for line,(a,b) in zip(f,ends.items(),strict=True):
            start,stop,key,refs = json.loads(line)
            if not ((a,b)==(start,stop)):
                raise AssertionError()
            family.setdefault(key,a)
            strict_key = hashlib.sha256(json.dumps([key,refs]).encode()).digest()
            strict.setdefault(strict_key,a)
            family[a] = family[key]
            strict[a] = strict[strict_key]
            for off,kind,x in refs:
                pc = a+off
                if kind=='indirect':
                    indirect[a]+=1
                    continue
                through = kind in ('branch_slot','mem')
                dst = img.relative.get(x) if through else x
                if dst in ends:
                    edges[a].add((pc,kind,dst,x if through else 0))
                    if through:
                        used.add(x)
                elif kind in ('branch_slot','call','jump'):
                    unresolved[a]+=1
                if dst in groups and kind in ('lea','mem'):
                    for slot in groups[dst]:
                        edges[a].add((pc,'table',img.relative[slot],slot))
                        used.add(slot)
                if dst in loc:
                    locations[a].add((pc,dst,loc[dst]))
                    if owners[dst]:
                        paths[a].add(owners[dst])
                if dst in literals:
                    strings[a].add((pc,dst))
            for pc,k,dst,slot in edges[a]:
                if dst!=a:
                    inc[dst].add(a)
    return edges,inc,locations,paths,strings,slots,used,unresolved,indirect,family,strict


def registry(img,ends):
    doc = json.loads(pinned('research/catalogue/byte-coverage.json'))
    reg, nonfull = {}, []
    for w in doc['windows']+doc['extent_mismatches']:
        if w['target']!='node115':
            continue
        a,b = w['start'],w['end']
        if ends.get(a)!=b:
            if w['component'] in LANE and not w.get('dependency'):
                nonfull.append(w['id'])
            continue
        off = img.offset(a)
        if not (hashlib.sha256(img.data[off:off+b-a]).hexdigest()==w['target_body_sha256']):
            raise AssertionError()
        if not (a not in reg):
            raise AssertionError()
        reg[a] = w
    return reg, nonfull


def status(w):
    if not w:
        return 'open'
    if w.get('comparison_mode')=='extent-mismatch':
        return 'extent'
    return 'raw' if w['raw_equal'] else 'reloc' if w['relocation_qualified'] else 'different'


def classify(ends,reg,entries,paths,locations,inc,slots,used):
    labels,why = {},{}
    for a in ends:
        w = reg.get(a)
        if w:
            labels[a] = 'dep/'+w['dependency'] if w.get('dependency') else w['component']
            why[a]='registry'
        elif len(entries[a]|paths[a])>1:
            labels[a],why[a]='mixed','conflict'
        elif entries[a]:
            labels[a],why[a]=next(iter(entries[a])),'entry'
        elif paths[a]:
            labels[a],why[a]=next(iter(paths[a])),'location'
        elif locations[a]:
            labels[a],why[a]='foreign','location'
    # Least fixed point. All incoming non-self edges must already agree.
    # Unobserved descriptor consumers and cycles remain unresolved.
    depth = 0
    while True:
        pending = {}
        for a in inc.keys()-labels.keys():
            if slots[a]-used:
                continue
            sources = {labels.get(x) for x in inc[a]}
            if len(sources)==1 and next(iter(sources)) in LANE[:-1]:
                pending[a]=next(iter(sources))
        if not pending:
            break
        depth += 1
        for a,c in pending.items():
            labels[a],why[a]=c,'exclusive-'+str(depth)
    return labels,why


def generate():
    img = Image(TARGET.read_bytes())
    ends = dict(load_fdes(img.data))
    mapped,entries,literals = mapping(img,ends)
    reg,nonfull = registry(img,ends)
    edges,inc,locations,paths,strings,slots,used,missing,indirect,family,strict = graph(
        img,ends,literals)
    # Keep the caller-only prediction before adding the independently
    # compared leaf visitors. Do not grant the old allocation extra weight.
    blob = (HERE.parent/'RE-001-node115-abci-leaf-visitors/census.json').read_bytes()
    if not (hashlib.sha256(blob).hexdigest()=='0abaa8d0402e1a7bae8c12479e7efde9eac25af9d695b48509f74ba29ccef005'):
        raise AssertionError()
    visitors = {row['start'] for row in json.loads(blob)['records']}
    others = {a:w for a,w in reg.items() if a not in visitors}
    prior, reasons = classify(ends,others,entries,paths,locations,inc,slots,used)
    holdout = {}
    for row in json.loads(blob)['records']:
        a = row['start']
        if not (ends[a]==row['end']):
            raise AssertionError()
        if not (prior[a]=='abci' and reasons[a].startswith('exclusive')):
            raise AssertionError()
        holdout[hex(a)] = reasons[a]
        if a in reg:
            if not (row['symbol']=='name' and reg[a]['component']=='abci'):
                raise AssertionError()
            continue
        if not (row['symbol']=='empty' and not row['raw_diff']):
            raise AssertionError()
        reg[a] = dict(component='abci',raw_equal=True,relocation_qualified=False,
                      id=f'node115-abci-leaf-visitor-{a:x}')
    labels,why = classify(ends,reg,entries,paths,locations,inc,slots,used)
    # Two kinds of repeated bodies that shape matching alone conflates.
    if not (family[0x2dc4330]==family[0x3cdf6b0] and strict[0x2dc4330]!=strict[0x3cdf6b0]):
        raise AssertionError()
    if not (strict[0x4507070]==strict[0x141b610]):
        raise AssertionError()
    if not ((0x26684dc,'table',0x141b610,0x643df28) in edges[0x26684d0]):
        raise AssertionError()
    if not ('foundation' in paths[0x2dc4330] and 'node-runtime' in entries[0x2cef8f0]):
        raise AssertionError()
    if not (not (slots[0x23924f0] or slots[0x2b81650])):
        raise AssertionError()
    if not (0x41d6981 not in ends):
        raise AssertionError()
    if not (labels[0x2cef8f0].startswith('dep/') and labels[0x2cd8370]=='node-runtime'):
        raise AssertionError()
    if not (labels[0x2e11b00]=='mixed' and status(reg[0x47710e0])=='reloc'):
        raise AssertionError()
    if not (slots[0x5bd79f0]-used=={0x64bebc8}):
        raise AssertionError()
    if not ((0x2cef8f7,'lea',0x2cd8370,0) in edges[0x2cef8f0]):
        raise AssertionError()
    if not ((0x2cd83a2,'call',0x2ae1690,0) in edges[0x2cd8370]):
        raise AssertionError()
    if not ((0x27027d1,'call',0x24e8860,0) in edges[0x2702730]):
        raise AssertionError()
    if not (all(entries[a] for a in [0x2e07a00,0x1501290,0x154ce40])):
        raise AssertionError()
    # A consumer of the constants panic Location is excluded by C3.
    if not ('constants' in paths[0x2e11b00] and 'constants' not in entries[0x2e11b00]):
        raise AssertionError()
    def member(a):
        c = labels.get(a)
        if c not in LANE:
            return False
        if c=='constants':
            return 'constants' in entries[a]
        return (why[a]=='registry' or why[a]=='entry' or
                (why[a]=='location' and c in mapped[a] and bool(inc[a])))
    members = {a for a in ends if member(a)}
    if not (len([a for a in members if labels[a]=='constants'])==47):
        raise AssertionError()
    incoming_owners = {a: {labels[x] for x in inc[a] if x in labels
                           and not labels[x].startswith('dep/') and labels[x] not in ('foreign','mixed')}
                       for a in ends}
    summary = dict(sha256=SHA,base=BASE,visitor_holdout=holdout,full_fdes=len(ends),outside_complete_fde=nonfull,
                   graph_edges=sum(map(len,edges.values())),components={})
    roots = {a for a in ends if entries[a] or labels.get(a) in LANE}
    selected = roots | {a for a in ends if mapped[a] or strings[a]}
    for a in roots:
        selected.update(inc[a])
        selected.update(d for _,_,d,_ in edges[a])
    selected.update(a for a in ends if labels.get(a) in LANE or paths[a].intersection(LANE))
    # Follow the remaining foundation data slot one relocation further.
    # This is a potential upcast, not a directly observed method call.
    if not ((0x5bd784a,'table',0x5bd79f0,0x64bebe8) in edges[0x5bd74a0]):
        raise AssertionError()
    chain = {}
    for va,dst in [(0x64bec10,0x64bebc8),(0x64bebc8,0x5bd79f0),
                   (0x64bebe8,0x5bd79f0),(0x64bebe0,0x2f1ee20),
                   (0x64bec00,0x5bd7cf0),(0x64bec08,0x2f1ee20)]:
        if not (img.relative[va]==dst):
            raise AssertionError()
        chain[hex(va)] = hex(dst)
    for va in [0x64bebc8,0x64bebe8]:
        if not (struct.unpack_from('<QQ',img.data,img.offset(va)+8)==(56,8)):
            raise AssertionError()
    summary['foundation_secondary_table'] = chain
    for c in LANE:
        scope = {a for a in members if labels[a]==c}
        reached = {dst for a in scope for pc,k,dst,p in edges[a]} - scope
        selected.update(reached)
        def bucket(b):
            name = labels.get(b,'unknown')
            if name.startswith('dep/'):
                return 'dependency'
            if name==c:
                return 'candidate'
            if name=='unknown' and len(incoming_owners[b])>1:
                return 'shared_use'
            if name in ('unknown','mixed','foreign'):
                return name
            return 'cross_component'
        summary['components'][c] = dict(
            measured=len(scope),bytes=sum(ends[a]-a for a in scope),
            status=Counter(status(reg.get(a)) for a in scope),
            basis=Counter(why[a] for a in scope),
            shared_use=sum(len(incoming_owners[a])>1 for a in scope),
            entry_points=sum(c in names for names in entries.values()),
            shapes=len({family[a] for a in scope}),with_destinations=len({strict[a] for a in scope}),
            exclusive_only=sum(labels[a]==c and why[a].startswith('exclusive') for a in labels),
            mapped_outside=sum(c in names and a not in scope for a,names in mapped.items()),
            foreign_first_party_location=sum(bool(paths[a]-{c}) for a in scope),
            direct_frontier=Counter(bucket(a) for a in reached),
            unmapped_branch_sites=sum(missing[a] for a in scope),
            indirect_sites=sum(indirect[a] for a in scope),
            unreferenced_slots=sum(len(slots[a]-used) for a in scope))
    def join(seq):
        return ','.join(sorted(seq)) or '-'
    lines = ['start\tend\tmember\tallocation\tbasis\tcomparison\twindow_id\tmapped\tentry\tlocation_owners\tlocations\tliteral_sites\tshape\twith_targets\tdata_slots\tunseen_slots\tcaller_components\tcallers\tunresolved_branch\tindirect']
    xrefs = ['source\tpc\tkind\ttarget\tslot']
    for a in sorted(selected):
        w = reg.get(a)
        lines.append('\t'.join([hex(a),hex(ends[a]),labels[a] if a in members else '-',
            labels.get(a,'unknown'),why.get(a,'-'),status(w),w['id'] if w else '-',
            join(mapped[a]),join(entries[a]),join(paths[a]),
            join(f'{pc:x}/{p:x}/{path.split("/code_Mainnet/")[-1]}' for pc,p,path in locations[a]),
            join(f'{pc:x}/{p:x}' for pc,p in strings[a]),hex(family[a]),hex(strict[a]),
            join(map(hex,slots[a])),join(map(hex,slots[a]-used)),join(incoming_owners[a]),str(len(inc[a])),
            str(missing[a]),str(indirect[a])]))
    for a in ends:
        for pc,k,dst,p in sorted(edges[a]):
            if a in roots or dst in roots:
                if not (a in selected and dst in selected):
                    raise AssertionError()
                xrefs.append(f'{a:x}\t{pc:x}\t{k}\t{dst:x}\t{p:x}')
    for name,rows in [('inventory',lines),('edges',xrefs)]:
        raw = ('\n'.join(rows)+'\n').encode()
        summary[name] = dict(rows=len(rows)-1,sha256=hashlib.sha256(raw).hexdigest())
        path = HERE/(name+'.tsv.gzip')
        if sys.argv[1:]==['--write']:
            path.write_bytes(gzip.compress(raw,mtime=0))
        else:
            if not (gzip.decompress(path.read_bytes())==raw):
                raise AssertionError()
    return summary


if __name__=='__main__':
    result = generate()
    path = HERE/'summary.json'
    if sys.argv[1:]==['--write']:
        path.write_text(json.dumps(result,indent=2,sort_keys=True)+'\n')
    else:
        if not (json.loads(path.read_bytes())==result):
            raise AssertionError()
    for c,r in result['components'].items():
        print(c,r['measured'],r['status'],r['basis'],r['exclusive_only'])
