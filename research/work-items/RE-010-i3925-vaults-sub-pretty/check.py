"""RE-010 #3925. Place the pretty JSON writer from independent #115 references."""
import argparse
import io
import json
import re
import runpy
import struct
from pathlib import Path

import capstone
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
parent = runpy.run_path('research/work-items/RE-010-i3925-vaults-borrowed-parents/check.py')
v, reg = parent['v'], parent['reg']
extents, frame = parent['extents'], parent['frame']
PACKET = 'research/work-items/RE-010-i3925-vaults-sub-pretty'
BIN = 'hl_i3925_b8_json_pretty'
def build(out,n):
    release = out/'x86_64-unknown-linux-gnu/release'
    funcs = {}
    for p in (release/'deps').glob(BIN+'-*.rcgu.o'):
        obj = p.read_bytes()
        if obj.startswith(b'\x7fELF') and not p.name.endswith('.rcgu.o.rcgu.o'):
            for name,b,rs in v.object_relocated_functions(obj):
                funcs[name] = b,rs
    part = 'SubAccount'
    name, = [s for s in funcs if f'sub..{part}$GT$9serialize' in s]
    body,slots = funcs[name]
    helpers = {r['symbol']:funcs[r['symbol'].removeprefix('.text.')] for r in slots if r['kind']==4}
    exe = release/BIN
    linked = exe.read_bytes()
    with exe.open('rb') as stream:
        tab = ELFFile(stream).get_section_by_name('.symtab')
        sym, = tab.get_symbol_by_name(name)
        a = sym['st_value']
        row = extents(linked)[a]
        assert sym['st_size']==len(body)==row['end']-a==n and row['lsda'] is None
        assert v.bp.compare(body,v.va_bytes(linked,a,n),slots)['relocation_qualified']
    return name,body,slots,helpers,row,frame(linked,row,'cie'),frame(linked,row,'fde')


# Collector, call, Vault writer, end-of-map witness, key witnesses.
CASES = {
    0x274bc70:(0x2573ae0,0x2573f4f,0x28ba160,0x276c680,0x274c270,0x274c270),
    0x366b500:(0x4650f90,0x465143f,0x44a6320,0x36c7750,0x366b850,0x366b850),
    0x4d6e0f0:(0x504f720,0x504fb8f,0x4d7ea60,0x4d79af0,0x4d6f1c0,0x4d96340),
}
N = 836


def predict(data,fdes,a):
    cs = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    cs.detail = True
    for x in CASES:
        assert v.va_bytes(data,x,N)==bytes(N)

    def size(x):
        return fdes[x]['end']-x if x in fdes else 0

    def edges(x):
        assert x not in CASES
        for i in cs.disasm(v.va_bytes(data,x,size(x)),x):
            if 'rip' in i.op_str:
                yield i.address,i.address+i.size+i.disp
            elif i.mnemonic=='call' and i.operands[0].type==capstone.CS_OP_IMM:
                yield i.address,i.operands[0].imm

    collector,site,vault,end,n,sm = CASES[a]
    assert (site,a) in set(edges(collector)) and size(collector) in (2461,2532)
    assert v.va_bytes(data,site,1)==b'\xe8'
    assert size(vault)==976 and size(end) in (836,678)
    witnesses = {x:list(edges(x)) for x in sorted({vault,end,n,sm})}

    def key(w,k):
        p, = {x for _,x in witnesses[w] if x<0x1000000 and v.va_bytes(data,x,1)==k}
        return p

    def call(length):
        q, = {x for _,x in witnesses[vault] if size(x)==length}
        return q

    first = [key(n,b'n'),call(322),key(sm,b's'),call(520),call(260),key(sm,b'm')]
    tail = [x for _,x in witnesses[end][-16:]]
    if size(end)==678:
        tail = tail[1:]
        tail.insert(11,call(142))
    assert v.va_bytes(data,tail[0],1)==b'\n' and size(tail[1])==106
    assert tail[3]==tail[5]==tail[9]==tail[10]==tail[11]==call(142)
    assert v.va_bytes(data,tail[6],15)==b'internal error:'
    assert {tail[i] for i in (4,6,7,8,13)} <= {x for _,x in witnesses[vault]}
    targets = first+first[3:5]+tail
    elf = ELFFile(io.BytesIO(data))
    dyn = elf.get_section_by_name('.rela.dyn')
    names = elf.get_section(dyn['sh_link'])
    relative = {}
    for q,info,add in struct.iter_unpack('<QQq',dyn.data()):
        if q in targets:
            if q==tail[2]:
                assert info & 0xffffffff==6 and names.get_symbol(info>>32).name=='memcpy'
                memcpy = q
            else:
                assert info==8
                relative[q] = add
    assert memcpy==tail[2] and len(relative)==7
    assert [size(relative[tail[i]]) for i in (4,8,13,15)]==[121,18,25,25]
    for i,line,col in [(7,664,42),(12,2022,9),(14,2032,9)]:
        q = tail[i]
        assert struct.unpack('<QII',v.va_bytes(data,q+8,16))==(59,line,col)
        assert v.va_bytes(data,relative[q],59).endswith(b'/serde_json/src/ser.rs')
    print(hex(site),'->',hex(a),'keys',*[hex(first[k]) for k in (0,2,5)],'tail',hex(end))
    return dict(collector=collector,site=site,targets=targets,edges=witnesses,relative=relative,memcpy=memcpy)


def evaluate(data,fdes,a,result,proof):
    name,body,slots,helpers,src,cie,fde = result
    size = len(body)
    row = fdes[a]
    assert row['end']==a+size and row['section']=='.text' and row['lsda'] is None
    hits = v.masked_hits(data,body,slots)
    assert hits==list(CASES)
    target = v.va_bytes(data,a,size)
    code = bytearray(body)
    callees = {}
    for r,d in zip(slots,proof['targets'],strict=True):
        pos = r['offset']
        assert r['addend']==-4 and code[pos:pos+4]==bytes(4)
        assert r['kind']==2 or (r['kind']==4 and code[pos-1]==0xe8) or (r['kind']==9 and (code[pos-2:pos]==b'\xff\x15' or r['symbol']=='memcpy'))
        struct.pack_into('<i',code,pos,d-a-pos-4)
        if r['kind']==4 and hex(d) not in callees:
            b,rs = helpers[r['symbol']]
            t = v.va_bytes(data,d,fdes[d]['end']-d)
            diff = None if len(b)!=len(t) else [i for i in range(len(b)) if b[i]!=t[i] and i not in v.mask_of(rs)]
            callees[hex(d)] = dict(size=len(b),target_size=len(t),object_sha256=v.sha(b),
                target_sha256=v.sha(t),slots=[s['offset'] for s in rs],unmasked_diffs=diff)
            print('helper',hex(d),len(b),len(t),diff)
    code = bytes(code)
    assert code==target and v.masked_hits(data,code,[])==[a]
    before,actual,_,neg = v.check(data,a,body,slots)
    assert actual==proof['targets']
    outside = size-4*len(slots)
    assert neg==dict(bit_flip_sites=outside,bit_flips_rejected=outside,reloc_shifts_rejected=len(slots),truncation_rejected=1)
    for r in slots:
        bad = bytearray(code)
        bad[r['offset']] ^= 1
        assert bad!=target
    assert cie==frame(data,row,'cie')
    moved = bytearray(fde)
    struct.pack_into('<Ii',moved,4,row['fde']+4-row['cie'],a-row['fde']-8)
    assert moved==frame(data,row,'fde')
    print(hex(a),v.sha(body),before['raw_equal_bytes'],outside,len(slots),v.sha(code),size,len(cie),len(fde))
    print('three erased functions, two builds, all wrong destinations rejected',neg)
    item = dict(target_sha256=v.TARGET_SHA256,start=a,end=a+size,source_frame=src,target_frame=row,
                cie=cie.hex(),source_fde=fde.hex(),placed_fde=moved.hex(),symbol=name,slots=slots,masked_hits=hits,
                object_sha256=v.sha(body),target_body_sha256=v.sha(code),before=before,
                after=v.bp.compare(code,target,[]),witnesses=proof,helpers=callees,controls=neg)
    return item,code


def stable(doc):
    # Ignore only local symbol hashes and pre-placement frame coordinates across paths.
    for row in doc['records']:
        for obj in [row,*row['slots']]:
            obj['symbol'] = re.sub(r'[a-f0-9]{16,32}|(?<=\.llvm\.)\d+', '<hash>', obj['symbol'])
        del row['source_frame'],row['source_fde']
    return doc


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('dirs',nargs=2,type=Path)
    ap.add_argument('--register',action='store_true')
    ap.add_argument('--write',action='store_true')
    args = ap.parse_args()
    assert args.dirs[0].resolve()!=args.dirs[1].resolve()
    result = build(args.dirs[0],N)
    assert result==build(args.dirs[1],N)
    body,slots = result[1:3]
    assert len(slots)==24 and slots[10]['symbol']=='memcpy'
    data = v.load_target()
    fdes = extents(data)
    print(v.TARGET_SHA256)
    text = v.TextView(data)
    base = data.index(text.blob)-text.va
    blind = bytearray(data)
    for a in CASES:
        blind[base+a:base+a+N]=bytes(N)
    predictions = {a:predict(bytes(blind),fdes,a) for a in CASES}
    existing = reg.load()['windows']
    records,windows,placed = [],[],b''
    for a,proof in predictions.items():
        item,code = evaluate(data,fdes,a,result,proof)
        wrong = bytearray(code)
        for i,j in ((2,5),(5,2)):
            pos = slots[i]['offset']
            struct.pack_into('<i',wrong,pos,proof['targets'][j]-a-pos-4)
        assert wrong!=code and not v.masked_hits(data,wrong,[])
        assert not v.bp.compare(body,v.va_bytes(data,a+1,N),slots)['relocation_qualified']
        item['swapped_key_diff'] = [i for i in range(N) if wrong[i]!=code[i]]
        print('s/m swap rejected',item['swapped_key_diff'],'shift rejected')
        records.append(item)
        old, = [w for w in existing if w['target']=='node115' and w['start']<a+N and w['end']>a]
        if old.get('placement_evidence')==PACKET+'/records.json':
            old = old['prior_candidate']
        assert old['id']==f'node115-i3925-b8-vaults-{a:x}' and old['component']=='vaults'
        assert old['start']==a and old['end']==a+N and old['target_body_sha256']==v.sha(code)
        src = old['source']
        assert src['body_sha256']==v.sha(body)
        assert Path(src['path']).read_bytes()[src['offset']:src['offset']+N]==body
        source = dict(path=PACKET+'/placed.bin',encoding='binary',offset=len(placed),length=N,body_sha256=v.sha(code))
        w = dict(old,prior_candidate=old,placement_evidence=PACKET+'/records.json',source=source,
                 boundary_basis='Complete #115 .text FDE, rebuilt STT_FUNC, held-out placement and CIE/FDE replay in RE-010-i3925-vaults-sub-pretty')
        del w['relocations']
        windows.append(w)
        placed += code
    files = {'records.json':(json.dumps(dict(target_sha256=v.TARGET_SHA256,records=records),indent=1, sort_keys=True)+'\n').encode(),
             'placed.bin':placed,'object.bin':body}
    for path,b in files.items():
        if args.write:
            (HERE/path).write_bytes(b)
        saved = (HERE/path).read_bytes()
        if path=='records.json':
            assert stable(json.loads(saved))==stable(json.loads(b))
        else:
            assert saved==b
    if args.register:
        reg.replace_windows(windows,evidence={PACKET+'/'+k:v.sha((HERE/k).read_bytes()) for k in files})


if __name__=='__main__':
    main()
