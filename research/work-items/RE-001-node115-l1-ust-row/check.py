"""RE-001 #3929. Bound the Locus.ust row and distinguish its serde_json caller."""
import importlib.util
import json
from pathlib import Path
import struct
import sys

import capstone


def _strict_all(iterable):
    """strict-all: like all(), but an empty iterable is False, not vacuously True."""
    items = list(iterable)
    return bool(items) and all(items)


HERE = Path(__file__).resolve().parent
BASE = Path('research/work-items')
PACKET = 'research/work-items/RE-001-node115-l1-ust-row'
PREFIX = 'node115-l1-ust-row-'
sys.path.insert(0, str(BASE/'RE-001-node115-l1-size-readers'))
from sizes import ctx, read, dest, sha, image, fs, v
from byte_progress import compare


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, BASE/path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


m = load('structs', 'RE-002-node115-elf-json-struct-readers/replay.py')
ROW = 0x40630d0
PAIR = 0x3f726a0
DIFF = [485, 517, 1034, 1523, 2244, 2552, 2744, 2788]
# Name, output offset, map call, decoder, sequence call
FIELDS = [
    ('ln', 0, 0x4063a36, 0x3ef2dc0, 0x406327a),
    ('R', 8, 0x4063a75, 0x3ef3110, 0x4063b51),
    ('C', 16, 0x4063979, 0x3fbc6a0, 0x4063c89),
    ('P', 24, 0x40639b8, 0x3fbc6a0, 0x4063cc0),
    ('t', 48, 0x4063889, 0x3fd2100, 0x4063d7d),
    ('no', 32, 0x4063aad, 0x3ef3110, 0x4063ddf),
    ('f', 62, 0x406390e, 0x3fd2570, 0x4063e06),
    ('r', 40, 0x40639f7, 0x3ef3110, 0x4063e2b),
    ('a', 60, 0x4063949, 0x3c2a060, 0x4063e97),
    ('s', 61, 0x40638d0, 0x4515460, 0x4063ebd),
]


def call(site):
    assert read(site, 1) == b'\xe8'
    return dest(site, 1)


def branches(md, target):
    ins = {i.address:i for i in md.disasm(target, ROW)}
    assert sum(i.size for i in ins.values()) == len(target)
    assert call(0x470ac16) == PAIR and call(0x3f72943) == ROW and call(0x4063380) == 0x41fe460
    jt = dest(0x4063395, 3)
    blocks = [jt+x for x in struct.unpack('<11i', read(jt, 44))]
    assert len(set(blocks)) == 11
    for i, (key, offset, site, decoder, seq) in enumerate(FIELDS):
        cmp = ins[blocks[i]]
        guard = ins[cmp.address+cmp.size]
        assert cmp.mnemonic == 'cmp' and guard.mnemonic in ('je','jne')
        fail = int(guard.op_str, 16)
        assert read(dest(fail, 3), len(key)) == key.encode()
        # Follow both edges after the duplicate guard until the first call.
        todo, seen, calls = [guard.address+guard.size], set(), set()
        while todo:
            pc = todo.pop()
            if pc in seen:
                continue
            seen.add(pc)
            inst = ins[pc]
            if inst.mnemonic == 'call':
                calls.add(pc)
                continue
            if inst.mnemonic.startswith('j'):
                todo.append(int(inst.op_str, 16))
            if inst.mnemonic != 'jmp':
                todo.append(pc+inst.size)
        assert site in calls and call(site) == decoder
        step = call(seq)
        if i >= 6:
            assert call(step+18) == 0x3f4cb30
            assert call(step+(64 if key=='r' else 65)) == decoder
        else:
            assert step == decoder
        print(key, offset, hex(blocks[i]), hex(site), hex(decoder), hex(seq), hex(step))
    assert [(ins[p].op_str.split(',')[0]) for p in range(0x4063f0b,0x4063f58)
            if p in ins and '[rbx' in ins[p].op_str] == [
        'qword ptr [rbx]', *[f'qword ptr [rbx + {hex(i)}]' if i >= 10 else 'qword ptr [rbx + 8]'
                              for i in (8,16,24,32,40)],
        'dword ptr [rbx + 0x30]', 'qword ptr [rbx + 0x34]', 'byte ptr [rbx + 0x3c]',
        'byte ptr [rbx + 0x3d]', 'byte ptr [rbx + 0x3e]']
    assert all(ins[i].op_str == 'ebp, 0xf6401a' for i in (0x4063c22, 0x4063db1))
    return blocks


def unwind(directory, model, name, a):
    c,f,ls = ctx['read_frames'](directory, dict(body=model['body'], kind='output' if a==COLLECT else 'second'), name)
    r = fs[a]
    assert (len(c),len(f),len(ls)) == (32,84,80 if a==ROW else 60 if a==COLLECT else 64)
    assert c[19:23] == f[8:12] == f[17:21] == bytes(4)
    cie,fde = bytearray(c),bytearray(f)
    struct.pack_into('<i',cie,19,ctx['slot']-r['cie']-19)
    struct.pack_into('<Ii',fde,4,r['fde']+4-r['cie'],a-r['fde']-8)
    struct.pack_into('<i',fde,17,r['lsda']-r['fde']-17)
    for key,data in [('cie',cie),('fde',fde),('lsda',ls)]:
        assert data == read(r[key],len(data))
    return dict(cie=cie.hex(),fde=fde.hex(),lsda=ls.hex())


def extract(directory):
    objects = m.Objects(directory/'second/objects')
    models = list(objects.functions())
    main = {}
    for a,size in ((PAIR,1116),(ROW,4250)):
        model, = [x for x in models if '40630d0' in x['role'] and len(x['body'])==2*size]
        name, = [n for n,t in objects.names.items() if m.short(t)==model['role']]
        main[a] = (model, unwind(directory,model,name,a))
    return main, models


def evidence(model, a, im, helpers, models):
    code = bytes.fromhex(model['body'])
    r = fs[a]
    assert r['section']=='.text' and r['end']==a+len(code)
    target = read(a,len(code))
    fields, bindings = [], []
    for ref in model['fields']:
        i,k = ref['offset'],ref['kind']
        d = dest(a,i)
        assert ref['addend']==-4 and k in (2,4,9) and code[i:i+4]==bytes(4)
        fields.append(dict(offset=i,type=k,width=4,addend=-4,symbol=ref.get('role','local data')))
        bindings.append([i,d])
        if 'location' in ref:
            assert m.located(ref['location'],d,im)
        elif 'bytes' in ref:
            raw = bytes.fromhex(ref['bytes'])
            assert raw and raw==read(d,len(raw))
        elif 'table' in ref:
            assert [a+i for i in ref['table']] == branches(
                capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64),target)
        else:
            if 'words' in ref:
                (role,d), = m.words(ref['words'],d,im)
            else:
                role = ref['role']
                if k==9:
                    if d in im.imports:
                        assert role==im.imports[d]
                        continue
                    d = im.relative[d]
            if d in helpers or d==ROW or role=='_Unwind_Resume':
                continue
            assert d in fs
            end = fs[d]['end']
            hits = [x for x in models if x['role']==role and len(x['body'])==2*(end-d)
                    and m.maps.same(x,read(d,end-d))]
            assert len(hits)<=1
            helpers[d] = dict(end=end, role=role, model=hits[0] if hits else None)
    stats = compare(code,target,fields)
    assert stats['non_relocation_difference_offsets'] == (DIFF if a==ROW else [])
    assert len(fields)==(80 if a==ROW else 28)
    assert _strict_all({code[i],target[i]}=={128,136} for i in stats['non_relocation_difference_offsets'])
    if a==PAIR:
        assert m.match(model,target,a,im)
        assert list(v.masked_hits(image.data,code,fields))==[a]
        for bad in (target[:-1],target+b'\0',bytes([target[0]^1])+target[1:]):
            assert not m.maps.same(model,bad)
        assert not compare(code,target,fields[1:])['relocation_qualified']
    print(hex(a),len(code),stats['raw_equal_bytes'],stats['equal_non_relocation_bytes'],
          stats['non_relocation_bytes'],len(fields),stats['non_relocation_difference_offsets'])
    return dict(start=a,end=r['end'],source_body_sha256=sha(code),target=target.hex(),
                relocations=fields,bindings=bindings,comparison=stats,model=model,extent=r)


def bind(records, im):
    # Keep only unambiguous bindings from previously rebuilt second-crate readers.
    corpus = json.loads((BASE/'RE-002-node115-elf-json-struct-readers/records.json').read_bytes())
    assert corpus['target_sha256']==v.TARGET_SHA256
    def key(field):
        return json.dumps({k:t for k,t in field.items() if k!='offset'},sort_keys=True)
    known = {}
    for peer in corpus['records']:
        a = peer['start']
        if m.crate(a)!='second':
            continue
        model = corpus['models'][peer['model']]
        raw = read(a,peer['end']-a)
        assert sha(raw)==peer['sha256'] and m.match(model,raw,a,im)
        for field in model['fields']:
            d = dest(a,field['offset'])
            known.setdefault(key(field),{}).setdefault(d,a)
    for rec in records:
        a = rec['start']
        linked = bytearray.fromhex(rec['model']['body'])
        sources = []
        for field,(i,d) in zip(rec['model']['fields'],rec['bindings'],strict=True):
            peers = known.get(key(field),{})
            if len(peers)==1:
                (bound,peer), = peers.items()
                assert bound==d, (hex(a),i,field,hex(bound),hex(d))
                sources.append([i,peer])
            else:
                bound = d
            struct.pack_into('<i',linked,i,bound-a-i-4)
        target = bytes.fromhex(rec['target'])
        assert [i for i,(x,y) in enumerate(zip(linked,target,strict=True)) if x!=y]==(
            DIFF if a==ROW else [])
        print('peer fields',hex(a),len(sources),'of',len(rec['bindings']))
        rec['peer_fields'] = sources
        rec['placed_sha256'] = sha(linked)


COLLECT = 0x470ab70
WRAPPER = 0x3fc3510


def collector(directory, prior, plain=False):
    from qty import C
    paths = sorted((directory/'output/objects').glob('*.o'))
    assert len(paths)==16
    funcs,globals_ = {},{}
    for p in paths:
        o = C.Obj(p)
        for x in o.st.iter_symbols():
            if x.name and isinstance(x['st_shndx'],int):
                globals_[x.name] = o,x
        for s,b,r,*_ in o.funcs:
            funcs[s] = (o,b,r)

    def label(o,x):
        return x.name or o.sections[x['st_shndx']].name.removeprefix('.text.')

    def at(s,offset):
        o,b,r = funcs[s]
        name, = [label(o,x) for i,k,x,add in r if i==offset and k==4 and add==-4]
        return name

    def record(s):
        o,b,r = funcs[s]
        return dict(symbol=s,body=b.hex(),fields=[
            dict(offset=i,type=k,width=4,addend=add,symbol=label(o,x),
                 **({'relaxation':'gottpoff-ie-le'} if k==22 else {})) for i,k,x,add in r])

    wrappers = []
    for s,(_,b,r) in funcs.items():
        if len(b)==776 and 'deserialize_seq' in s and compare(
                b,read(WRAPPER,776),record(s)['fields'])['relocation_qualified']:
            wrappers.append(s)
    root, = wrappers
    name = at(root,195)
    assert 'Pairs' in name and 'visit_seq' in name and call(WRAPPER+194)==COLLECT
    o,code,r = funcs[name]
    pair = at(name,167)
    row = at(pair,676)
    assert funcs[pair][1]==bytes.fromhex(prior[PAIR][0]['body'])
    assert funcs[row][1]==bytes.fromhex(prior[ROW][0]['body'])
    if plain:
        assert len(code)==836
        return record(name)
    assert len(code)==903
    item = record(name)
    a = COLLECT
    target = read(a,903)
    assert fs[a]['section']=='.text' and fs[a]['end']==a+903
    metrics = compare(code,target,item['fields'])
    assert metrics['raw_equal_bytes']==817 and metrics['relocation_qualified']
    # Independent RandomState witness in the earlier exchange reader.
    tls = read(0x2fb0190+0x132,4)
    assert int.from_bytes(tls,'little',signed=True)==-0x450 and call(0x2fb0190+0x593)==0x3f11000
    assert call(a+780)==0x3f11000
    bindings = []
    for i,k,x,add in r:
        d = dest(a,i)
        if k==22:
            assert i in (34,774) and 'RandomState3new4KEYS' in x.name and target[i:i+4]==tls
            for j in range(i-3,i):
                bad = bytearray(target)
                bad[j] ^= 1
                try:
                    z = compare(code,bad,item['fields'])
                except ValueError:
                    continue
                assert not z['relocation_qualified']
            d = -0x450
        elif k==2 and i in (79,99):
            assert d==0x648f9c8+add+4
            sec = x['st_shndx']
            assert o.bytes(sec)==read(0x648f9c8,32)==bytes(32)
            assert list(o.relocs[sec])==[0]
            ty,ref,off = o.relocs[sec][0]
            off += ref['st_value']
            assert ty==1 and o.bytes(ref['st_shndx'])[off:off+16]==read(
                image.relative[0x648f9c8],16)==bytes([255])*16
        elif k==2:
            owner,loc = globals_[x.name]
            section = loc['st_shndx']
            raw = owner.bytes(section)
            assert len(raw)==24 and raw[16:]==read(d+16,8)
            ty,ref,pos = owner.relocs[section][0]
            pos += ref['st_value']
            length = int.from_bytes(raw[8:16],'little')
            filename = owner.bytes(ref['st_shndx'])[pos:pos+length]
            elf_name = read(image.relative[d],int.from_bytes(read(d+8,8),'little'))
            assert ty==1 and all(p.endswith(b'hashbrown-0.15.2/src/raw/mod.rs') for p in (filename,elf_name))
        elif k==9:
            assert image.relative[d] in fs
        else:
            assert k==4 and (d in fs or x.name=='_Unwind_Resume')
        bindings.append([i,d])
    assert [call(a+i) for i in (166,387,438)]==[PAIR,0x4717440,0x3ed0850]
    assert read(a+0x1eb+2,8)+read(a+0x1dd+5,5)==b'duplicate key'
    results = []
    for i in (388,439,545,885):
        symbol = at(name,i)
        d = dest(a,i)
        helper = record(symbol)
        n = len(funcs[symbol][1])
        result = None if n!=fs[d]['end']-d else compare(funcs[symbol][1],read(d,n),helper['fields'])
        results.append(dict(start=d,end=fs[d]['end'],compiled=helper,result=result))
    return dict(start=a,end=a+903,model=item,relocations=item['fields'],bindings=bindings,
                source_body_sha256=sha(code),target=target.hex(),extent=fs[a],comparison=metrics,
                frames=unwind(directory,item,name,a),parent=record(root),helpers=results)


def main(left,right):
    assert sha(image.data)==v.TARGET_SHA256==m.SHA
    print(v.TARGET_SHA256)
    im = m.Image()
    primary,models = extract(left)
    other,second = extract(right)
    assert primary==other
    helpers,records,windows,buf = {},[],[],bytearray()
    path = PACKET+'/windows.json'
    for a,(model,frames) in primary.items():
        code = bytes.fromhex(model['body'])
        rec = evidence(model,a,im,helpers,models)
        rec.update(source_offset=len(buf),frames=frames)
        source = dict(path=PACKET+'/bodies.bin',encoding='binary',offset=len(buf),
                      length=len(code),body_sha256=sha(code))
        buf.extend(code)
        label = ('serde_json SeqAccess next_element_seed (User, UserState)' if a==PAIR else
                 'Exchange Locus.ust UserState JSON reader, eight stack displacement differences')
        win = dict(id=PREFIX+format(a,'x'),component='exchange',target='node115',
                   label=label+' ('+hex(a)+')',start=a,end=rec['end'],
                   target_body_sha256=sha(read(a,len(code))),source=source,
                   boundary_basis='Complete #115 FDE and Rust STT_FUNC, placed CIE, FDE and LSDA',
                   source_kind='Rust 1.95.0 ThinLTO serde_json 1.0.154, time parser stand-in',
                   evidence=path,relocations=dict(path=path,pointer=['records',len(records),'relocations']))
        if a==PAIR:
            win['dependency']='vendored-crates'
        records.append(rec)
        windows.append(win)
    for a,h in sorted(helpers.items()):
        if h['model']:
            assert h['model'] in second
        print('helper',hex(a),hex(h['end']),bool(h['model']),h['role'])
    for a in (0x38db600,0x42294e0,0x41fe460):
        assert m.match(helpers[a]['model'],read(a,fs[a]['end']-a),a,im) is not None
    assert read(dest(0x38db600,14),17)==b'a tuple of size 2'
    assert read(dest(0x42294e0,14),16)==b'struct UserState'
    assert not helpers[0x3fd2100]['model']
    # A missing sequence element has a distinct encoding in each same-size reader.
    for a,tag in [(0x3ef1130,2),(0x3eee8b0,5),(0x3eef2d0,3)]:
        assert read(a+96,5)==bytes([0x66,0xc7,3,0,tag])
        for b in (0x3ef1130,0x3eee8b0,0x3eef2d0):
            assert m.maps.same(helpers[a]['model'],read(b,109))==(a==b)
    assert len(helpers)==33 and sum(bool(h['model']) for h in helpers.values())==25
    bind(records, im)
    left_map,right_map,control_map = map(Path,sys.argv[3:6])
    assert left_map.resolve()!=right_map.resolve() and left.resolve()!=right.resolve()
    rec = collector(left_map,primary)
    assert rec==collector(right_map,other)
    baseline = collector(control_map,primary,True)
    print('collector',hex(COLLECT),'plain',len(baseline['body'])//2,
          'lookups',903,rec['comparison']['raw_equal_bytes'],rec['comparison']['non_relocation_bytes'])
    for helper in rec['helpers']:
        a = helper['start']
        result = helper['result']
        assert (result is None if a==0x3ed0850 else result['relocation_qualified'])
        print('collector helper',hex(a),helper['end']-a,len(helper['compiled']['body'])//2,
              'extent' if result is None else result['raw_equal_bytes'])
    code = bytes.fromhex(rec['model']['body'])
    rec.update(source_offset=len(buf),plain=baseline)
    windows.append(dict(id=PREFIX+format(COLLECT,'x'),component='exchange',target='node115',
        label='Exchange Locus.ust SeqMap<User, UserState> collection and duplicate rejection (0x470ab70)',
        start=COLLECT,end=COLLECT+len(code),target_body_sha256=sha(read(COLLECT,len(code))),
        source=dict(path=PACKET+'/bodies.bin',encoding='binary',offset=len(buf),
                    length=len(code),body_sha256=sha(code)),
        boundary_basis='Complete #115 FDE and Rust STT_FUNC, caller 0x3fc3510 and placed unwind records',
        source_kind='Rust 1.95.0 ThinLTO exchange SeqMap visitor, indexmap 2.7.1 and hashbrown 0.15.2',
        evidence=path,relocations=dict(path=path,pointer=['records',len(records),'relocations'])))
    buf.extend(code)
    records.append(rec)
    doc = dict(target=dict(path='artifacts/node/115/hl-node',sha256=v.TARGET_SHA256),
               windows=windows,records=records,fields=FIELDS,helpers=helpers)
    for name,data in [('bodies.bin',buf),('windows.json',(json.dumps(doc,indent=1)+'\n').encode())]:
        if '--write' in sys.argv:
            (HERE/name).write_bytes(data)
        assert (HERE/name).read_bytes()==data
        print(name,sha(data))


if __name__=='__main__':
    main(*map(Path,sys.argv[1:3]))
    if '--register' in sys.argv:
        assert HERE==Path(PACKET).resolve()
        reg = load('ust_registration','RE-006-node115-orderbook-fde-rebuild/register.py')
        reg.PACKET,reg.PREFIX = PACKET,PREFIX
        reg.DEFAULT_SHARD = 'research/byte-windows/fp-exchange.json'
        reg.PINNED = ('README.md','check.py','row.rs','windows.json','bodies.bin','build.sh','map.sh')
        reg.main()
