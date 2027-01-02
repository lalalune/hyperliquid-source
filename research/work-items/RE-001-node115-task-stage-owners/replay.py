"""RE-001 #3929. Resolve the two Stage drops in the eight-component review set. MIT."""
from collections import Counter, defaultdict
import csv
import gzip
import io
import json
from pathlib import Path
import sys


def _strict_all(iterable):
    """strict-all: like all(), but an empty iterable is False, not vacuously True."""
    items = list(iterable)
    return bool(items) and all(items)


P = Path(__file__).resolve().parent
HB = Path('research/work-items/RE-001-node115-heartbeat-config')
sys.path.insert(0, str(HB))
from check import (Image, TARGET, SHA, ELFFile, load_fdes, eh_frame_records, sha,
                   read, dest, fields, unwind)
from buckets import inv

BASE = '673fc4ffc779b35b9c3ddec71181ca2d8bc42adb'
CACHE_SHA = '90f6ab9ce04dfd9361fbd1aa3316416f9b48bbbc47bf4f7ddabb6233c29de40e'
F, D = 0x5a45d00, 0x2e8ef20
FS, DS = 0x5a4bb50, 0x2e8eff0
FC, DC = 0x5a4bf80, 0x2e8f020
IO, SLOT, FREE, RESUME = 0x2e8f350, 0x64df4a0, 0x635de30, 0x63f0a50
LAYOUT = {
    FS: {16:F, 42:SLOT}, FC: {33:SLOT, 43:F},
    DS: {16:D, 42:SLOT}, DC: {33:SLOT, 43:D},
    F: {79:SLOT, 132:SLOT, 183:SLOT, 191:RESUME},
    D: {79:SLOT, 117:SLOT, 137:IO, 182:SLOT, 190:RESUME},
    IO: {104:SLOT, 131:SLOT, 178:SLOT, 194:SLOT, 202:RESUME},
}
CALLERS = {
    F: {FS, FC, 0x5a4daa0, 0x5a90520, 0x5a99860},
    D: {DS, DC, 0x2e8f050, 0x2e91590, 0x2e917a0},
    FS: {0x5a90520, 0x5a99860}, DS: {0x2e91590},
    FC: {0x5a4daa0}, DC: {0x2e8f050},
}


def objects(path):
    found = defaultdict(list)
    dns = path.name == 'dns'
    for obj in sorted(path.glob('poll.poll.*.rcgu.o')):
        e = ELFFile(io.BytesIO(obj.read_bytes()))
        for sym in e.get_section_by_name('.symtab').iter_symbols():
            n = sym.name
            if sym['st_info']['type'] != 'STT_FUNC' or not sym['st_size'] or 'drop_in_place' not in n:
                continue
            if 'core..Stage$LT$tokio..runtime..blocking..task..BlockingTask' in n:
                a = DS if dns else FS
            elif 'core..CoreStage$LT$tokio..runtime..blocking..task..BlockingTask' in n:
                a = DC if dns else FC
            elif 'core..result..Result$LT$core..result..Result' in n and 'JoinError' in n:
                a = D if dns else F
                assert ('IntoIter$LT$core..net..socket_addr..SocketAddr' in n if dns else 'anyhow..Error' in n)
            elif dns and 'drop_in_place$LT$std..io..error..Error$GT$17h' in n:
                a = IO
            else:
                continue
            sec = e.get_section(sym['st_shndx'])
            assert sym['st_value'] == 0 and sec.data_size == sym['st_size']
            unit = int(obj.name.split('-cgu.')[1].split('.')[0])
            found[a].append((unit, e, sec, n))
    return found


def qualified(img, frame, a, candidate):
    unit, e, sec, name = candidate
    b = sec.data()
    t = read(img, a, frame['end']-a)
    assert len(b) == len(t)
    mask = set()
    relocs = []
    for (o,k,add,sym),(expected,d) in zip(fields(e,sec), LAYOUT[a].items(), strict=True):
        assert (o,k,add) == (expected,9 if d == SLOT else 4,-4)
        assert b[o:o+4] == bytes(4) and dest(t,a,o) == d
        if d == SLOT:
            assert sym.name == '_rjem_sdallocx' and img.relative[d] == FREE
        elif d == RESUME:
            assert sym.name == '_Unwind_Resume' and img.within(d,'.plt')
        else:
            assert 'drop_in_place' in sym.name
        mask.update(range(o,o+4))
        relocs.append([o,k,add,sym.name,d])
    def accepts(body):
        return (len(body)==len(b) and all(i in mask or x==body[i] for i,x in enumerate(b))
                and all(dest(body,a,o)==d for o,d in LAYOUT[a].items()))
    assert accepts(t) and not accepts(t[:-1]) and not accepts(t+b'\0')
    for i in range(len(t)):
        assert not accepts(t[:i]+bytes([t[i]^1])+t[i+1:])
    if a in (FS,DS,FC,DC):
        other = {FS:DS,DS:FS,FC:DC,DC:FC}[a]
        off = 16 if a in (FS,DS) else 43
        assert not accepts(t[:off]+(LAYOUT[other][off]-a-off-4).to_bytes(4,'little',signed=True)+t[off+4:])
    return dict(start=a, end=frame['end'], unit=unit, name=name, target=t.hex(), source=b.hex(),
                raw=sum(x==y for x,y in zip(b,t)), fixed=len(t)-len(mask), fields=relocs,
                unwind=unwind(img,e,sec,frame))


def compare(root,img,frames):
    file, dns, wrong = (objects(root/mode) for mode in ('file','dns','wrong'))
    selected = {}
    for a, unit in [(FS,3),(FC,3),(F,3),(DS,0),(DC,0),(D,1),(IO,1)]:
        chosen, = [c for c in (file if a in (FS,FC,F) else dns)[a] if c[0]==unit]
        selected[a] = qualified(img,frames[a],a,chosen)
    for s,c,o in [(FS,FC,F),(DS,DC,D)]:
        symbol = selected[s]['fields'][0][3]
        assert selected[c]['fields'][1][3] == symbol
        if s == FS:
            assert symbol == selected[F]['name']
        else:
            # DNS cgu.0 uses a different ThinLTO copy of the same specialization.
            assert symbol != selected[D]['name']
            assert symbol.split('.llvm.')[0] == selected[D]['name'].split('.llvm.')[0]
            assert any(n == symbol and sec.data_size == 350 for _,_,sec,n in dns[D])
    assert selected[D]['fields'][2][3] == selected[IO]['name']
    controls = []
    for mode, entries in [('file',file),('wrong',wrong),('dns',dns)]:
        for a, variants in sorted(entries.items()):
            for unit,e,sec,name in variants:
                if mode != 'wrong' and unit == selected[a]['unit']:
                    continue
                b = sec.data()
                t = bytes.fromhex(selected[a]['target'])
                rels = [[o,k,ad,q.name] for o,k,ad,q in fields(e,sec)]
                mask = {i for o,_,_,_ in rels for i in range(o,o+4)}
                diff = None if len(b)!=len(t) else [i for i in range(len(b)) if i not in mask and b[i]!=t[i]]
                controls.append(dict(mode=mode,unit=unit,start=a,name=name,body=b.hex(),fields=rels,diff=diff))
                if mode=='wrong' and unit==3:
                    assert (diff==[116,117,118,122] and '21$u5d$' in name) if a==F else diff==[]
    assert any(r['mode']=='file' and r['start']==F and len(r['diff'])==47 for r in controls)
    for a,r in selected.items():
        print(hex(a),r['end']-a,'raw',r['raw'],'fixed',r['fixed'],'fields',len(r['fields']))
    return selected,controls


def siblings(img,ends,selected):
    results = {}
    for a,r in selected.items():
        b = bytes.fromhex(r['source'])
        mask = {i for o in LAYOUT[a] for i in range(o,o+4)}
        candidates = [q for q,end in ends.items() if end-q==len(b)]
        matches = {}
        for q in candidates:
            t = read(img,q,len(b))
            if all(i in mask or x==b[i] for i,x in enumerate(t)):
                matches[q] = [dest(t,q,o) for o in LAYOUT[a]]
        if a in (FS,DS):
            assert set(matches)=={FS,DS} and matches[FS]!=matches[DS]
        elif a in (FC,DC):
            assert set(matches)=={FC,DC} and matches[FC]!=matches[DC]
        elif a==F:
            assert set(matches)=={F}
        elif a==D:
            assert set(matches)=={D,0x2e8d5f0} and matches[0x2e8d5f0][2]==0x2e8d830
        else:
            assert len(matches)==77
        print('same extent',hex(a),len(candidates),'same fixed bytes',len(matches))
        results[hex(a)] = dict(candidates=len(candidates),references=[[q,*ds] for q,ds in matches.items()])
    return results


def async_stages(root,img,ends,registry):
    """A setter references both a Stage drop and the precise future that it drops."""
    variants = defaultdict(list)
    for obj in sorted((root/'worker').glob('poll.poll.*.rcgu.o')):
        e = ELFFile(io.BytesIO(obj.read_bytes()))
        for s in e.iter_sections():
            if not s.name.startswith('.text') or 'drop_in_place' not in s.name:
                continue
            for role in ('Stage','CoreStage'):
                if 'core..'+role+'$LT$poll..main' in s.name:
                    variants[role].append((e,s))
    assert len(variants['Stage'])==2 and len(variants['CoreStage'])==1
    assert len({s.data() for e,s in variants['Stage']})==1
    shapes = {}
    for role,options in variants.items():
        e,s = options[0]
        b = s.data()
        refs = []
        for o,k,add,sym in fields(e,s):
            name = sym.name or e.get_section(sym['st_shndx']).name
            assert add==-4 and b[o:o+4]==bytes(4)
            refs.append([o,k,name])
        offsets = [92,112,157,165] if role=='Stage' else [26,106,157,165]
        assert [o for o,k,n in refs]==offsets
        child = 112 if role=='Stage' else 26
        for o,k,n in refs:
            if o==child:
                assert k==4 and 'drop_in_place$LT$poll..main' in n
            elif o==165:
                assert k==4 and n=='_Unwind_Resume'
            else:
                assert k==9 and n=='_rjem_sdallocx'
        assert len(b)==169
        mask = {i for o in offsets for i in range(o,o+4)}
        matched = {}
        for a,end in ends.items():
            if end-a!=len(b):
                continue
            raw = read(img,a,len(b))
            if all(i in mask or x==raw[i] for i,x in enumerate(b)):
                matched[a] = [dest(raw,a,o) for o in offsets]
        shapes[role] = dict(name=s.name,body=b.hex(),fields=refs,sites=matched)
    stage = shapes['Stage']['sites']
    core = shapes['CoreStage']['sites']
    assert len(stage)==53 and len(core)==32 and stage.keys().isdisjoint(core)
    targets = {a for a in stage if registry.get(a,{}).get('component')=='node-runtime'
               and not registry[a].get('dependency')}
    assert len(targets)==15 and len({stage[a][1] for a in targets})==15
    assert targets.isdisjoint(img.relative.values())
    calls = defaultdict(list)
    with inv.CACHE.open() as records:
        assert json.loads(next(records))==[SHA,'5.0.7']
        for line,(q,end) in zip(records,ends.items(),strict=True):
            start,stop,_,refs = json.loads(line)
            assert (start,stop)==(q,end)
            for o,k,d in refs:
                if d not in targets:
                    continue
                assert k=='call' and registry[q]['dependency']=='vendored-crates'
                raw = read(img,q+o,5)
                assert raw[0]==0xe8 and dest(raw,q+o,1)==d
                calls[d].append([q,end,q+o,raw.hex(),registry[q]['id']])
    assert set(calls)==targets and sum(map(len,calls.values()))==52
    frames = {r['start']:dict(r,end=ends[r['start']]) for r in eh_frame_records(img.data)[1]
              if r['start'] in targets}
    e,s = variants['Stage'][0]
    rows = []
    for a in sorted(targets):
        setter, = [q for q,_,_,_,_ in calls[a] if 'set_stage' in registry[q]['label']]
        call = read(img,setter+0x7d,5)
        assert call[0]==0xe8
        future = dest(call,setter+0x7d,1)
        assert future in ends
        raw = read(img,a,169)
        def accepts(body):
            if len(body)!=169:
                return False
            fixed = lambda x: x[:92]+x[96:112]+x[116:157]+x[161:165]
            return (fixed(body)==fixed(s.data()) and
                    [dest(body,a,o) for o in (92,112,157,165)]==[SLOT,future,SLOT,RESUME])
        assert accepts(raw) and not accepts(raw[:-1]) and not accepts(raw+b'\0')
        assert _strict_all(not accepts(raw[:i]+bytes([x^1])+raw[i+1:]) for i,x in enumerate(raw))
        for other in targets-{a}:
            field = (stage[other][1]-a-116).to_bytes(4,'little',signed=True)
            assert not accepts(raw[:112]+field+raw[116:])
        child = registry.get(future,{})
        rows.append(dict(start=a,end=ends[a],target=raw.hex(),id=registry[a]['id'],
                         raw=sum(i==j for i,j in zip(raw,s.data())),fixed=153,callers=calls[a],
                         unwind=unwind(img,e,s,frames[a]),setter=setter,call=call.hex(),
                         future=[future,ends[future],child.get('id'),inv.status(child)],
                         companion=[q for q,ds in core.items() if ds[0]==future]))
    assert _strict_all(r['unwind']['same_fixed'] for r in rows)
    assert sum(r['raw'] for r in rows)==2317 and sum(len(r['companion']) for r in rows)==4
    print('async stages',len(rows),'incoming',sum(map(len,calls.values())),
          'raw',sum(r['raw'] for r in rows),'fixed',153*len(rows),'companions',sum(len(r['companion']) for r in rows))
    print('future comparisons',sorted(Counter(r['future'][3] for r in rows).items()))
    return dict(shapes=shapes,rows=rows)


def inventory(img,ends,registry,workers):
    info = json.loads((HB/'routes.json').read_bytes())
    original = gzip.decompress((HB/'members.tsv.gzip').read_bytes())
    assert sha(original) == info['members_sha256'] and info['target'] == SHA
    rows = list(csv.DictReader(original.decode().splitlines(),delimiter='\t'))
    members = {int(r['start'],16):r for r in rows}
    assert len(members)==len(rows)==10057
    assert {a for a,r in members.items() if r['shape']==hex(DS)} == {DS,FS}
    assert {a for a in LAYOUT if a in members} == {DS,FS}
    assert {a for a in LAYOUT if a not in registry} == {F}
    for a in (DS,FS):
        r = members.pop(a)
        assert r['component']==registry[a]['component']=='node-runtime'
        assert r['comparison']==inv.status(registry[a])=='reloc'
        assert r['window']==registry[a]['id'] and not registry[a].get('dependency')
        assert r['with_targets']==hex(a) and int(r['distinct_bindings'])==2
    assert {r['future'][0] for r in workers['rows']} & members.keys()=={0x5a5c2e0}
    assert members[0x5a5c2e0]['component']=='consensus'
    for row in workers['rows']:
        a = row['start']
        r = members.pop(a)
        assert r['window']==row['id'] and r['component']=='node-runtime'
        assert r['comparison']==inv.status(registry[a])
    summary = {}
    for c in inv.LANE:
        group = [a for a,r in members.items() if r['component']==c]
        assert _strict_all(int(members[a]['end'],16)==ends[a] for a in group)
        states = Counter(members[a]['comparison'] for a in group)
        summary[c] = dict(intervals=len(group),bytes=sum(ends[a]-a for a in group),comparisons=states)
        print(c,len(group),sorted(states.items()))
    assert summary['node-runtime']['intervals']==745 and len(members)==10040
    return dict(members_source=info['members_sha256'], exclude=[DS,FS]+[r['start'] for r in workers['rows']], components=summary)


def trace(img,ends,reg):
    assert sha(inv.CACHE.read_bytes()) == CACHE_SHA
    incoming = defaultdict(set)
    edges = []
    extra = {(0x5a79730,0x5a4daa0),(0x5a96140,0x50dc740),(0x5a96140,0x5a44190),
             (0x5a96140,0x5a99860),(0x5a96140,0x5a4daa0)}
    table = 0x64ba480
    slots = [img.relative[table+8*i] for i in range(7)]
    assert slots[0]==0x5a96140 and slots[3]==0x5a90520 and all(d in ends for d in slots)
    assert CALLERS.keys().isdisjoint(img.relative.values())
    anchors = {0x5a79e54:table, 0x5a96309:0x64b8118}
    locations = img.locations()
    assert locations[0x64b8118].endswith('base/src/fu.rs')
    assert read(img,0x64b8118+16,8) == bytes.fromhex('c300000020000000')
    with inv.CACHE.open() as records:
        assert json.loads(next(records))==[SHA,'5.0.7']
        for line,(a,end) in zip(records,ends.items(),strict=True):
            start,stop,_,refs = json.loads(line)
            assert (start,stop)==(a,end)
            for o,k,d in refs:
                pc = a+o
                if pc in anchors:
                    b = read(img,pc,7)
                    assert k=='lea' and b[1]==0x8d and dest(b,pc,3)==d==anchors.pop(pc)
                elif d in CALLERS or (a,d) in extra:
                    b = read(img,pc,5)
                    assert b[0]=={'jump':0xe9,'call':0xe8}[k] and dest(b,pc,1)==d
                    if d in CALLERS:
                        incoming[d].add(a)
                else:
                    continue
                edges.append([a,end,pc,k,b.hex(),d,ends.get(d)])
    assert sum(r[5] in CALLERS for r in edges)==15
    assert not anchors and incoming==CALLERS and extra <= {(r[0],r[5]) for r in edges}
    assert _strict_all(reg[a].get('dependency')=='vendored-crates' for a in incoming[FS]|incoming[DS])
    assert _strict_all(reg[a].get('dependency')=='rust-core' for a in incoming[FC]|incoming[DC])
    history = {}
    for a in sorted(set(LAYOUT)|{r[0] for r in edges}|{FREE}):
        w = reg.get(a,{})
        history[hex(a)] = [ends[a],w.get('id'),w.get('component'),w.get('dependency'),inv.status(w)]
    print('caller sites',sum(r[5] in CALLERS for r in edges),'table',hex(table),'slot 3',hex(slots[3]))
    return dict(table=table,slots=slots,edges=edges,registry=history)


def run(root):
    img = Image(TARGET.read_bytes())
    assert sha(img.data)==SHA
    ends = dict(load_fdes(img.data))
    frames = {r['start']:dict(r,end=ends[r['start']]) for r in eh_frame_records(img.data)[1] if r['start'] in LAYOUT}
    print('node 115',SHA,'registry',BASE)
    selected,controls = compare(root,img,frames)
    inv.BASE = BASE
    registry,_ = inv.registry(img,ends)
    assert '_rjem_sdallocx' in registry[FREE]['label']
    workers = async_stages(root,img,ends,registry)
    result = dict(workers=workers,target=SHA,snapshot=BASE,values=list(selected.values()),controls=controls,
                  siblings=siblings(img,ends,selected),graph=trace(img,ends,registry),
                  inventory=inventory(img,ends,registry,workers))
    assert _strict_all(r['unwind']['same_fixed'] for r in selected.values())
    print('file and DNS intervals',len(selected),'bytes',sum(r['end']-r['start'] for r in selected.values()),
          'raw',sum(r['raw'] for r in selected.values()),'fixed',sum(r['fixed'] for r in selected.values()))
    return json.dumps(result,indent=2,sort_keys=True)+'\n'


if __name__=='__main__':
    assert __debug__
    data = run(Path(sys.argv[1]))
    path = P/'records.json'
    if sys.argv[2:]==['--write']:
        path.write_text(data)
    else:
        assert path.read_text()==data
