"""RE-001 #3929. RPC file task, raw task tables and output cleanup. MIT."""
from collections import defaultdict
import csv
import gzip
import io
import json
from pathlib import Path
import struct
import sys


def _strict_all(iterable):
    """strict-all: like all(), but an empty iterable is False, not vacuously True."""
    items = list(iterable)
    return bool(items) and all(items)


HERE = Path(__file__).resolve().parent
BASE = Path('research/work-items/RE-001-node115-heartbeat-config')
sys.path.insert(0, str(BASE))
from check import Image, TARGET, SHA, ELFFile, load_fdes, eh_frame_records, read, sha, dest, fields, unwind, VECTOR
from buckets import inv

RPC, TASK, POLL, CLEAN = 0x5a79730, 0x64ba480, 0x5a96140, 0x5a44190
SCHEDULE, SLOT, FREE = 0x5a97c40, 0x64df4a0, 0x635de30
METHODS = ('poll','schedule','dealloc','try_read_output','drop_join_handle_slow','drop_abort_handle','shutdown')
CACHE_SHA = '90f6ab9ce04dfd9361fbd1aa3316416f9b48bbbc47bf4f7ddabb6233c29de40e'


def probe(root, img, frame):
    candidates = []
    for file in root.glob('unwind.unwind.*.rcgu.o'):
        e = ELFFile(io.BytesIO(file.read_bytes()))
        for sym in e.get_section_by_name('.symtab').iter_symbols():
            if '7dispose17h' in sym.name and sym['st_info']['type'] == 'STT_FUNC' and sym['st_size']:
                sec = e.get_section(sym['st_shndx'])
                assert sym['st_value'] == 0 and sec.data_size == sym['st_size']
                candidates.append((e, sec, sym.name))
    (e, sec, name), = candidates
    (off, kind, add, symbol), = fields(e, sec)
    assert (off, kind, add, symbol.name) == (55, 9, -4, '_rjem_sdallocx')
    body = sec.data()
    assert body[53:] == bytes.fromhex('ff2500000000')
    return dict(name=name, body=body.hex(), frame=unwind(img,e,sec,frame),
                relocation=[off,kind,add,symbol.name])


def run(root):
    img = Image(TARGET.read_bytes())
    assert sha(img.data) == SHA and sha(inv.CACHE.read_bytes()) == CACHE_SHA
    ends = dict(load_fdes(img.data))
    frame, = [dict(r,end=ends[CLEAN]) for r in eh_frame_records(img.data)[1] if r['start'] == CLEAN]
    raw = read(img, CLEAN, ends[CLEAN]-CLEAN)
    assert len(raw) == 59
    good, bad = (probe(root/stage, img, frame) for stage in ('normal','wrong'))
    b = bytes.fromhex(good['body'])
    control = bytes.fromhex(bad['body'])
    def accepts(x):
        return (len(x) == len(b) and x[:55] == b[:55] and dest(x,CLEAN,55) == SLOT
                and img.relative[SLOT] == FREE)
    assert accepts(raw) and not accepts(raw[:-1]) and not accepts(raw+b'\0')
    assert not accepts(control[:55]+raw[55:])
    for i in range(len(raw)):
        assert not accepts(raw[:i]+bytes([raw[i]^1])+raw[i+1:])
    tables = {}
    for slot, d in img.relative.items():
        if d != SCHEDULE:
            continue
        p = slot-8
        assert p%8 == 0 and img.within(p,'.data.rel.ro')
        methods = tuple(img.relative[p+8*i] for i in range(7))
        offsets = struct.unpack('<QQQ', read(img,p+56,24))
        assert all(x in ends for x in methods) and offsets[1:] == (32,48)
        assert _strict_all(p+8*i not in img.relative for i in range(7,10))
        tables[p] = (methods,offsets)
    assert len(tables) == 37 and len(set(tables.values())) == 2
    assert [p for p,(v,o) in tables.items() if v[0]==POLL or o[0]==96] == [TASK]
    assert _strict_all(v[0]==0x5a93140 and o[0]==88 for p,(v,o) in tables.items() if p!=TASK)
    assert set(tables[TASK][0]) & set(tables[TASK-80][0]) == {SCHEDULE}
    assert TASK+8 not in tables
    xrefs = defaultdict(list)
    calls = []
    sites = {}
    with inv.CACHE.open() as records:
        assert json.loads(next(records)) == [SHA,'5.0.7']
        for line,(a,end) in zip(records,ends.items(),strict=True):
            start,stop,_,refs = json.loads(line)
            assert (start,stop) == (a,end)
            for offset,k,d in refs:
                pc = a+offset
                if d in tables:
                    ins = read(img,pc,7)
                    assert k == 'lea' and ins[1] == 0x8d and dest(ins,pc,3) == d
                    xrefs[d].append((a,end,pc,ins.hex()))
                if d in (CLEAN,VECTOR) and k == 'call':
                    ins = read(img,pc,5)
                    assert ins[0] == 0xe8 and dest(ins,pc,1) == d
                    calls.append([a,pc,d,ins.hex()])
                if a in (RPC,POLL):
                    sites[pc] = (k,d)
    assert [(a,pc,d) for a,pc,d,_ in calls] == [(POLL,0x5a9631b,VECTOR),(POLL,0x5a96612,CLEAN)]
    assert xrefs.keys() == tables.keys() and all(len(v)==1 for v in xrefs.values())
    assert len({v[0][0] for v in xrefs.values()}) == len(tables)
    assert xrefs[TASK][0][0:3] == (RPC,ends[RPC],0x5a79e54)
    assert read(img,0x5a79e5b,8) == bytes.fromhex('4889b42490000000')
    locations = img.locations()
    witnesses = []
    for pc,path,line,col in [(0x5a799eb,'node/src/consensus/rpc.rs',218,31),
                             (0x5a79ddb,'base/src/lu.rs',116,5),
                             (0x5a96309,'base/src/fu.rs',195,32),
                             (0x5a964fc,'tokio/src/runtime/blocking/task.rs',32,14)]:
        kind,p = sites[pc]
        assert kind == 'lea' and locations[p].endswith(path)
        assert read(img,p+16,8) == struct.pack('<II',line,col)
        witnesses.append([pc,p,path,line,col])
    for pc,text in [(0x5a798f7,b'\xc0&/override_consensus_rpc_c_signers.json\0'),
                    (0x5a79d97,b'async_loadp'),(0x5a964f5,b'[internal exception] blocking task ran twice.')]:
        kind,p = sites[pc]
        assert kind == 'lea' and read(img,p,len(text)) == text
        witnesses.append([pc,p,text.hex()])
    info = json.loads((BASE/'routes.json').read_bytes())
    inv.BASE = info['snapshot']
    members = gzip.decompress((BASE/'members.tsv.gzip').read_bytes())
    assert info['target'] == SHA and sha(members) == info['members_sha256']
    owned = {int(r['start'],16):r['component'] for r in csv.DictReader(members.decode().splitlines(), delimiter='\t')}
    assert {s for v in xrefs.values() for s,_,_,_ in v if s in owned} == {RPC}
    assert owned[RPC]=='consensus' and owned[VECTOR]=='foundation' and CLEAN not in owned
    registry,_ = inv.registry(img,ends)
    assert '_rjem_sdallocx' in registry[FREE]['label'] and registry[FREE]['dependency']=='native-libraries'
    targets = {d for methods,_ in tables.values() for d in methods}
    assert len(targets)==13 and not targets & owned.keys()
    assert targets-registry.keys()=={POLL} and CLEAN not in registry
    methods = []
    for a in sorted(targets):
        w = registry.get(a,{})
        assert a == POLL or w['dependency']=='vendored-crates'
        methods.append([a,ends[a],w.get('id'),inv.status(w)])
    print('node 115',SHA,inv.BASE)
    print('tables',len(tables),'slots',7*len(tables),'unique',len(targets),'bytes',sum(ends[d]-d for d in targets))
    print('methods',[(hex(a),state) for a,_,_,state in methods])
    print('cleanup',hex(CLEAN),len(raw),'raw',sum(x==y for x,y in zip(b,raw,strict=True)),'fixed',55,'GOT',hex(SLOT),hex(FREE))
    print('stride 21 fixed differences',[i for i in range(55) if b[i]!=control[i]])
    return dict(target=SHA,snapshot=inv.BASE,positive=good,negative=bad,original=raw.hex(),slot=SLOT,destination=FREE,
                tables=[[p,*tables[p],*xrefs[p][0]] for p in sorted(tables)],roles=METHODS,methods=methods,
                sites=witnesses,calls=calls,reader=[VECTOR,ends[VECTOR]],cleanup=[CLEAN,ends[CLEAN]])


if __name__ == '__main__':
    assert __debug__
    data = json.dumps(run(Path(sys.argv[1])),indent=2,sort_keys=True)+'\n'
    path = HERE/'records.json'
    if sys.argv[2:]==['--write']:
        path.write_text(data)
    else:
        assert data == path.read_text()
