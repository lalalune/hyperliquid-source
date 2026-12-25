"""#3929. Compare the foundation drop templates to the eight-component snapshot."""
from collections import Counter
import csv
import json
from pathlib import Path
import runpy
import sys

HERE = Path(__file__).resolve().parent
ITEMS = HERE.parent
PRIOR = ITEMS/'RE-001-node115-record-drops'
META = ITEMS/'RE-001-node115-perp-meta-copies'
sys.path.insert(0,str(ITEMS/'RE-001-node115-bound-fields'))
from rebuild import Target, sha, compare, refs, a

if not __debug__ or len(sys.argv)!=5:
    raise SystemExit('review.py BASE GRAPH BUILDS OUT')
base, graph, builds, out = map(Path,sys.argv[1:])
out.mkdir(exist_ok=True,parents=True)
t = Target()
assert sha(t.data) == a.SHA
print('node #115',a.SHA)
log = (PRIOR/'inventory.log').read_text().splitlines()
for filename in ['members.tsv','edges.jsonl','shared.tsv']:
    assert filename+' '+sha((graph/filename).read_bytes()) in log
assert (graph/'members.tsv').read_bytes() == (PRIOR/'members.tsv').read_bytes()
with (graph/'members.tsv').open() as f:
    members = {int(r['start'],16):r for r in csv.DictReader(f,delimiter='\t')}
with (graph/'edges.jsonl').open() as f:
    edges = {r['start']:r for r in map(json.loads,f)}
assert members.keys()==edges.keys()
sys.path.insert(0,'tools')
from byte_progress import load_registry
reg = load_registry(base)
assert sha(json.dumps(reg,sort_keys=True,separators=(',',':')).encode()) == '97422224f6ec02bbf5dbfe9c8c307d767f29471679685e5706630062bc39fc59'
windows = {r['start']:r for r in reg['windows'] if r['target']=='node115'}
for folder in (ITEMS/'RE-001-node115-leaf-receivers',ITEMS/'RE-001-node115-bound-fields',PRIOR,META,HERE):
    data = (folder/'census.json').read_bytes()
    doc = json.loads(data)
    assert doc['target_sha256']==a.SHA
    delta = runpy.run_path(str(folder/'census.py'))['build_delta'](
        doc['records'], sha((folder/'bodies.bin').read_bytes()), sha(data))
    for row in delta['windows']:
        assert row['start'] not in windows
        windows[row['start']] = row
new = {r["start"] for folder in (META,HERE) for r in json.loads((folder/"census.json").read_bytes())["records"]}
assert len(new)==7 and not new.intersection(members)
for v in members.keys() & windows.keys():
    assert members[v]['evidence']==windows[v]['id']
# Check every pointer and caller independently of first-party membership.
incoming, relative = {}, {}
for s,v in t.relative.items():
    relative.setdefault(v,[]).append(s)
scan = Path('work/eight-refs.jsonl')
assert sha(scan.read_bytes())=='90f6ab9ce04dfd9361fbd1aa3316416f9b48bbbc47bf4f7ddabb6233c29de40e'
with scan.open() as f:
    assert json.loads(next(f))[0]==a.SHA
    for v,end,h,sites in map(json.loads,f):
        for off,kind,dest in sites:
            if kind in ('call','lea','jump') and v!=dest:
                incoming.setdefault(dest,set()).add(v)

def table(file,cols):
    tab = csv.writer(file,delimiter='\t',lineterminator='\n')
    tab.writerow(cols.split())
    return tab

def joined(seq):
    return ','.join(map(hex,sorted(seq))) or '-'

from rebuild import uw
import struct
image = uw.Image(t.data)
frames = Counter()
tables = []

def objects(folder, index, wanted):
    api = runpy.run_path(str(folder/'verify.py'))
    build = (builds/f'objects-{index}').resolve()
    api['compile_templates'](build)
    lib = 'foundation_l1map_dep' if index==1 else f'foundation_l1map_drops_w{index}_lib'
    found = {}
    for obj in sorted((build/'release/deps').glob(f'*.{lib}.*.rcgu.o.rcgu.o')):
        e = uw.Object(obj.read_bytes())
        for names,sec,pos,n in e.functions():
            for name in names:
                key = api['canon_sym'](name)
                if key in wanted:
                    found[key] = e,sec,pos,n
    assert set(found)==wanted
    return found


def check_object(source, v, model, rows):
    e,sec,pos,n = source
    raw = e.body(sec,pos,n)[0]
    assert len(raw)==n==len(model)
    rels = {k-pos:r for k,r in e.relocations(sec).items() if pos<=k<pos+n}
    assert set(rels)=={r['offset'] for r in rows}
    source_frame, frame = e.frame(sec,pos), image.frame(v)
    diffs = set(uw.differences(source_frame,frame))
    if 'cfa' in diffs:
        ca,cb = source_frame['cfa'],frame['cfa']
        end = uw.program_end(ca)
        if end==uw.program_end(cb) and ca[:end]==cb[:end] and not any(ca[end:]) and not any(cb[end:]):
            diffs.remove('cfa')
    if 'personality' in diffs and source_frame['personality']=='rust_eh_personality' and frame['personality']=='0x5cad7b0':
        diffs.remove('personality')
    frames[tuple(sorted(diffs))] += 1
    fixed = bytearray(model)
    for x in rows:
        k = x['offset']
        kind,sym,add = rels[k]
        assert kind==x['kind'] and add==x['addend']
        fixed[k:k+4] = bytes(4)
    assert bytes(fixed)==raw
    return ','.join(sorted(diffs)) or '-',rels


def jump_table(source, rel, v, dst):
    e,sec,pos,n = source
    _,sym,add = rel
    _,_,table,base,_ = e.syms[sym]
    base += add+4
    assert e.section_name(table).startswith('.rodata') and 0x430400<=dst<=0xb9ea40-28
    expected = []
    for i in range(7):
        kind,label,delta = e.relocations(table)[base+4*i]
        _,_,section,at,_ = e.syms[label]
        assert kind==2 and section==sec
        expected.append(at+delta-4*i-pos)
    raw = t.read(dst,28)
    offsets = [dst+j-v for j in struct.unpack('<7i',raw)]
    boundaries = {i.address-v for i in t.disassemble(v,t.body(v))}
    assert set(offsets)<=boundaries
    match = offsets==expected
    tables.append([hex(v),hex(dst),raw.hex(),','.join(map(str,expected)),','.join(map(str,offsets)),int(match)])

held = set()
seen = set()
families = {}
bindings = {}
with (out/'drops.tsv').open('w') as drops, (out/'operands.tsv').open('w') as operands:
    tab = table(drops,'start end wave index role registry family binding callers slots frame_diff')
    links = table(operands,'start site bytes kind destination resolved registration')
    for i in range(1,4):
        folder = ITEMS/f'RE-001-i3906-foundation-l1map-drops-wave{i}'
        proof = json.loads((folder/'verify_result.json').read_bytes())
        bodies = (folder/'bodies.bin').read_bytes()
        assert proof['target_sha256']==a.SHA and sha(bodies)==proof['summary']['bodies_sha256']
        compiled = objects(folder,i,{r['template'] for r in proof['records']})
        counts, kinds = Counter(),Counter()
        for index,r in enumerate(proof['records']):
            v,end = r['start'],r['end']
            w = windows[v]
            assert v not in seen and t.fdes[v]['end']==end==w['end']
            seen.add(v)
            assert r['template'].startswith('_ZN4core3ptr') and 'drop_in_place$LT$' in r['template']
            assert 'L1Map' in r['template']
            native = t.body(v)
            off = r['source_offset']
            model = bodies[off:off+end-v]
            assert sha(native)==r['target_body_sha256']==w['target_body_sha256']
            assert sha(model)==r['source_body_sha256']
            rows = r['relocations']
            comp = compare(model,native,rows)
            assert comp['relocation_qualified'] and comp['raw_equal_bytes']==r['raw_equal_bytes']
            assert not compare(bytes([model[0]^1])+model[1:],native,rows)['relocation_qualified']
            frame,rels = check_object(compiled[r['template']],v,model,rows)
            fields = refs(t,v,native)
            assert sorted(fields)==sorted(x['offset'] for x in rows)
            fixed = bytearray(model)
            dests = []
            for x in rows:
                k = x['offset']
                assert (x['width'],x['addend'])==(4,-4)
                fixed[k:k+4] = bytes(4)
                ins,dst = fields[k]
                dests.append(dst)
                resolved = t.relative[dst] if x['kind']==9 else dst
                if x['placed']:
                    assert int(x['resolved_va'],16)==dst
                    assert dst == {'_rjem_sdallocx':0x64df4a0,'_Unwind_Resume':0x63f0a50}[x['symbol']]
                    assert native[k:k+4]==model[k:k+4]
                else:
                    assert model[k:k+4]==bytes(4)
                    if x['kind']==2:
                        assert ins.mnemonic=='lea'
                        jump_table(compiled[r['template']],rels[k],v,dst)
                    else:
                        assert resolved in t.fdes
                label = windows.get(resolved,{}).get('id','-')
                kinds[(x['kind'],x['placed'],label!='-')] += 1
                links.writerow([hex(v),hex(ins.address),ins.bytes.hex(),x['kind'],hex(dst),hex(resolved),label])
            key = (sha(fixed),tuple(sorted(fields)))
            family = families.setdefault(key,v)
            binding = bindings.setdefault((key,tuple(dests)),v)
            if v in members:
                assert members[v]['component']=='foundation' and members[v]['status']=='reloc'
                assert 'dependency' not in w
                held.add(v)
                role = 'same' if w['id']==r['id'] else 'alternate'
            else:
                assert w['dependency']=='rust-core'
                role = 'prior-core'
            counts[role] += 1
            sites,slots = incoming.get(v,set()),relative.get(v,[])
            assert sites or slots
            tab.writerow([hex(v),hex(end),i,index,role,w['id'],hex(family),hex(binding),joined(sites),joined(slots),frame])
        print('wave',i,sorted(counts.items()),sorted(kinds.items()))
print('physical',len(seen),'families',len(families),'bindings',len(bindings),'held',len(held))
with (out/'tables.tsv').open('w') as stream:
    table(stream,'start data bytes source_offsets target_offsets equal').writerows(tables)
print('unwind differences',sorted(frames.items()))
print('jump tables',len(tables),'equal',sum(x[-1] for x in tables))
assert frames=={():772} and len(tables)==139 and all(r[-1] for r in tables)
assert len(held)==630 and len(seen)==772
assert 0x3d010c0 in held and 0x3caac10 not in held
# Roll back one or both proposed deltas to separate the allocation effect.
active = members.keys()-held
edges_to_new = [(v,pc,k,d,s) for v in members for pc,k,d,s in edges[v]['outgoing'] if d in new]
for v,pc,k,d,s in sorted(edges_to_new):
    print(hex(v),hex(pc),k,hex(d),hex(s),'held' if v in held else 'retained')
for remove in [set(),held]:
    use = members.keys()-remove
    targets = {d for v in use for pc,k,d,s in edges[v]['outgoing'] if d not in members}
    print('held',len(remove),'external pre/post',len(targets-(windows.keys()-new)),len(targets-windows.keys()))
with (out/'members.tsv').open('w') as stream:
    tab = table(stream,'start end component basis status source_size raw fixed evidence family binding')
    for v in sorted(active):
        tab.writerow(list(members[v].values()))
for name in sorted({members[v]['component'] for v in active})+['all']:
    use = {v for v in active if name=='all' or members[v]['component']==name}
    counts = Counter(members[v]['status'] for v in use)
    aligned = sum(counts[k] for k in ('raw','raw-flagged','reloc'))
    external = {d for v in use for pc,k,d,s in edges[v]['outgoing'] if d not in members and d not in windows}
    print(name,len(use),aligned,len(use)-aligned,len(external),sorted(counts.items()))
for item in ['drops','operands','tables','members']:
    print(item,sha((out/(item+'.tsv')).read_bytes()))
