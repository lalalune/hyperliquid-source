"""RE-001 #3929. RPC file task, raw task tables and output cleanup. MIT."""
from collections import defaultdict
import csv
import gzip
import io
import json
from pathlib import Path
import struct
import sys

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
                if not (sym['st_value'] == 0 and sec.data_size == sym['st_size']):
                    raise AssertionError()
                candidates.append((e, sec, sym.name))
    (e, sec, name), = candidates
    (off, kind, add, symbol), = fields(e, sec)
    if not ((off, kind, add, symbol.name) == (55, 9, -4, '_rjem_sdallocx')):
        raise AssertionError()
    body = sec.data()
    if not (body[53:] == bytes.fromhex('ff2500000000')):
        raise AssertionError()
    return dict(name=name, body=body.hex(), frame=unwind(img,e,sec,frame),
                relocation=[off,kind,add,symbol.name])


def run(root):
    img = Image(TARGET.read_bytes())
    if not (sha(img.data) == SHA and sha(inv.CACHE.read_bytes()) == CACHE_SHA):
        raise AssertionError()
    ends = dict(load_fdes(img.data))
    frame, = [dict(r,end=ends[CLEAN]) for r in eh_frame_records(img.data)[1] if r['start'] == CLEAN]
    raw = read(img, CLEAN, ends[CLEAN]-CLEAN)
    if not (len(raw) == 59):
        raise AssertionError()
    good, bad = (probe(root/stage, img, frame) for stage in ('normal','wrong'))
    b = bytes.fromhex(good['body'])
    control = bytes.fromhex(bad['body'])
    def accepts(x):
        return (len(x) == len(b) and x[:55] == b[:55] and dest(x,CLEAN,55) == SLOT
                and img.relative[SLOT] == FREE)
    if not (accepts(raw) and not accepts(raw[:-1]) and not accepts(raw+b'\0')):
        raise AssertionError()
    if not (not accepts(control[:55]+raw[55:])):
        raise AssertionError()
    for i in range(len(raw)):
        if not (not accepts(raw[:i]+bytes([raw[i]^1])+raw[i+1:])):
            raise AssertionError()
    tables = {}
    for slot, d in img.relative.items():
        if d != SCHEDULE:
            continue
        p = slot-8
        if not (p%8 == 0 and img.within(p,'.data.rel.ro')):
            raise AssertionError()
        methods = tuple(img.relative[p+8*i] for i in range(7))
        offsets = struct.unpack('<QQQ', read(img,p+56,24))
        if not (all(x in ends for x in methods) and offsets[1:] == (32,48)):
            raise AssertionError()
        if not (all(p+8*i not in img.relative for i in range(7,10))):
            raise AssertionError()
        tables[p] = (methods,offsets)
    if not (len(tables) == 37 and len(set(tables.values())) == 2):
        raise AssertionError()
    if not ([p for p,(v,o) in tables.items() if v[0]==POLL or o[0]==96] == [TASK]):
        raise AssertionError()
    if not (all(v[0]==0x5a93140 and o[0]==88 for p,(v,o) in tables.items() if p!=TASK)):
        raise AssertionError()
    if not (set(tables[TASK][0]) & set(tables[TASK-80][0]) == {SCHEDULE}):
        raise AssertionError()
    if not (TASK+8 not in tables):
        raise AssertionError()
    xrefs = defaultdict(list)
    calls = []
    sites = {}
    with inv.CACHE.open() as records:
        if not (json.loads(next(records)) == [SHA,'5.0.7']):
            raise AssertionError()
        for line,(a,end) in zip(records,ends.items(),strict=True):
            start,stop,_,refs = json.loads(line)
            if not ((start,stop) == (a,end)):
                raise AssertionError()
            for offset,k,d in refs:
                pc = a+offset
                if d in tables:
                    ins = read(img,pc,7)
                    if not (k == 'lea' and ins[1] == 0x8d and dest(ins,pc,3) == d):
                        raise AssertionError()
                    xrefs[d].append((a,end,pc,ins.hex()))
                if d in (CLEAN,VECTOR) and k == 'call':
                    ins = read(img,pc,5)
                    if not (ins[0] == 0xe8 and dest(ins,pc,1) == d):
                        raise AssertionError()
                    calls.append([a,pc,d,ins.hex()])
                if a in (RPC,POLL):
                    sites[pc] = (k,d)
    if not ([(a,pc,d) for a,pc,d,_ in calls] == [(POLL,0x5a9631b,VECTOR),(POLL,0x5a96612,CLEAN)]):
        raise AssertionError()
    if not (xrefs.keys() == tables.keys() and all(len(v)==1 for v in xrefs.values())):
        raise AssertionError()
    if not (len({v[0][0] for v in xrefs.values()}) == len(tables)):
        raise AssertionError()
    if not (xrefs[TASK][0][0:3] == (RPC,ends[RPC],0x5a79e54)):
        raise AssertionError()
    if not (read(img,0x5a79e5b,8) == bytes.fromhex('4889b42490000000')):
        raise AssertionError()
    locations = img.locations()
    witnesses = []
    for pc,path,line,col in [(0x5a799eb,'node/src/consensus/rpc.rs',218,31),
                             (0x5a79ddb,'base/src/lu.rs',116,5),
                             (0x5a96309,'base/src/fu.rs',195,32),
                             (0x5a964fc,'tokio/src/runtime/blocking/task.rs',32,14)]:
        kind,p = sites[pc]
        if not (kind == 'lea' and locations[p].endswith(path)):
            raise AssertionError()
        if not (read(img,p+16,8) == struct.pack('<II',line,col)):
            raise AssertionError()
        witnesses.append([pc,p,path,line,col])
    for pc,text in [(0x5a798f7,b'\xc0&/override_consensus_rpc_c_signers.json\0'),
                    (0x5a79d97,b'async_loadp'),(0x5a964f5,b'[internal exception] blocking task ran twice.')]:
        kind,p = sites[pc]
        if not (kind == 'lea' and read(img,p,len(text)) == text):
            raise AssertionError()
        witnesses.append([pc,p,text.hex()])
    info = json.loads((BASE/'routes.json').read_bytes())
    inv.BASE = info['snapshot']
    members = gzip.decompress((BASE/'members.tsv.gzip').read_bytes())
    if not (info['target'] == SHA and sha(members) == info['members_sha256']):
        raise AssertionError()
    owned = {int(r['start'],16):r['component'] for r in csv.DictReader(members.decode().splitlines(), delimiter='\t')}
    if not ({s for v in xrefs.values() for s,_,_,_ in v if s in owned} == {RPC}):
        raise AssertionError()
    if not (owned[RPC]=='consensus' and owned[VECTOR]=='foundation' and CLEAN not in owned):
        raise AssertionError()
    registry,_ = inv.registry(img,ends)
    if not ('_rjem_sdallocx' in registry[FREE]['label'] and registry[FREE]['dependency']=='native-libraries'):
        raise AssertionError()
    targets = {d for methods,_ in tables.values() for d in methods}
    if not (len(targets)==13 and not targets & owned.keys()):
        raise AssertionError()
    if not (targets-registry.keys()=={POLL} and CLEAN not in registry):
        raise AssertionError()
    methods = []
    for a in sorted(targets):
        w = registry.get(a,{})
        if not (a == POLL or w['dependency']=='vendored-crates'):
            raise AssertionError()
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
    if not (__debug__):
        raise AssertionError()
    data = json.dumps(run(Path(sys.argv[1])),indent=2,sort_keys=True)+'\n'
    path = HERE/'records.json'
    if sys.argv[2:]==['--write']:
        path.write_text(data)
    else:
        if not (data == path.read_text()):
            raise AssertionError()
