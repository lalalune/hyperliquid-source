"""RE-010 #3925. Place four SubAccount MessagePack writers with both pairs erased."""
import argparse
import io
import json
import runpy
import struct
from pathlib import Path

import capstone
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
PACKET = 'research/work-items/' + HERE.name
lib = runpy.run_path(str(HERE.parent/'RE-010-i3925-vaults-sub-pretty/check.py'))
v, reg, extents, frame = (lib[k] for k in ('v','reg','extents','frame'))
BIN = 'hl_node115_vaults_action_ser'
# Caller, borrowed and owned siblings, n/s/m witnesses, lengths.
REGIONS = [
    (0x413fd30, 0x367e750, 0x367db10, (0x36cc2f0,0x3671020,0x3673160), (713,1270,532)),
    (0x52962f0, 0x4d6f4d0, 0x4d6f6c0, (0x4d6f4d0,0x4d77470,0x4d737d0), (735,1201,650)),
]
PAIRS = {412:[0x366b850,0x4d6df50], 726:[0x366b9f0,0x4d6e440]}


def rebuild(out):
    release = out/'release'
    funcs = {}
    for p in sorted((release/'deps').glob(BIN+'-*.rcgu.o')):
        if p.name.endswith('.rcgu.o.rcgu.o'):
            continue
        obj = p.read_bytes()
        if obj.startswith(b'\x7fELF'):
            for name,b,rs in v.object_relocated_functions(obj):
                funcs[name] = b,rs
    exe = (release/BIN).read_bytes()
    tab = ELFFile(io.BytesIO(exe)).get_section_by_name('.symtab')
    frames = extents(exe)
    results = {}
    for n in PAIRS:
        name, = [s for s,(b,rs) in funcs.items() if '..SubAccount$GT$9serialize' in s and len(b)==n]
        body,rs = funcs[name]
        sym, = tab.get_symbol_by_name(name)
        a = sym['st_value']
        f = frames[a]
        assert sym['st_size']==f['end']-a==n and f['lsda'] is None
        assert v.bp.compare(body,v.va_bytes(exe,a,n),rs)['relocation_qualified']
        helpers = {r['symbol']:funcs[r['symbol'].removeprefix('.text.')] for r in rs if r['kind']==4}
        results[n] = name,body,rs,helpers,f,frame(exe,f,'cie'),frame(exe,f,'fde')
    return results


def predict(data,fs,region,built):
    source,left,right,keys,(length,long,short) = REGIONS[region]
    md = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    md.detail = True

    def size(a):
        return fs[a]['end']-a if a in fs else 0

    def edges(a):
        stop = a
        for i in md.disasm(v.va_bytes(data,a,size(a)),a):
            stop = i.address+i.size
            if 'rip' in i.op_str:
                yield i.address,stop+i.disp
            elif i.mnemonic=='call' and i.operands[0].type==capstone.CS_OP_IMM:
                yield i.address,i.operands[0].imm
        assert stop==a+size(a)

    for n,pair in PAIRS.items():
        for a in pair:
            assert size(a)==n and v.va_bytes(data,a,n)==bytes(n)
    trace = {x:list(edges(x)) for x in sorted({source,left,right,*keys})}

    def refs(x):
        return {d for _,d in trace[x]}

    def one(x,n):
        d, = [a for a in refs(x) if size(a)==n]
        return d

    array = one(source,length)
    other, = [x for x in refs(left) if size(x)==length and x!=array]
    assert array in refs(left)
    reserve = one(source,142)
    assert reserve==one(right,142)
    slot, = [x for x in refs(left)&refs(right) if x>0x6400000 and not size(x)]
    dyn = ELFFile(io.BytesIO(data)).get_section_by_name('.rela.dyn')
    (kind,hexfn), = [(k,d) for p,k,d in struct.iter_unpack('<QQq',dyn.data()) if p==slot]
    assert kind==8 and size(hexfn)==398
    literals = {}
    for key,witness in zip('nsm',keys,strict=True):
        value, = [x for x in refs(witness) if x<0x1000000 and v.va_bytes(data,x,1)==key.encode()]
        literals[key] = value
    proof = dict(source=source,edges=trace,literals=literals,slot=slot,relative=hexfn)
    for n,pair in PAIRS.items():
        a = one(source,n)
        calls = [p for p,d in trace[source] if d==a]
        assert a==pair[region] and len(calls)==(3 if n==412 else 5)
        assert all(v.va_bytes(data,p,1)==b'\xe8' for p in calls)
        bindings = {'write_map_len':other,'write_array_len':array,'to_hex_raw':slot,
                    'do_reserve_and_handle':reserve,'write_str':one(left,long) if n==412 else one(right,short)}
        targets = []
        for r in built[n][2]:
            if r['kind']==2:
                dst = literals[bytes.fromhex(r['rodata_bytes']).decode()]
            else:
                label, = [k for k in bindings if k in r['symbol']]
                assert r['kind']==(9 if label=='to_hex_raw' else 4)
                dst = bindings[label]
            targets.append(dst)
        yield a,dict(proof,targets=targets,calls=calls)


def dependencies(data,fs,used):
    # Existing independent dependency builds, no new credit.
    offsets = {'rmp-encode':{0x3d4f6d0:15787,0x3d50270:16791,0x41c6110:23567,0x41c6610:24837,
                             0x57ce100:26564,0x57ceba0:27299,0x57cf860:30522,0x57cf5d0:29872},
               'sort-reverse':{0x43bd910:16969,0x5963a10:252537}}
    assert used==set().union(*offsets.values())
    for packet,table in offsets.items():
        code = (HERE.parent/f'RE-002-node115-{packet}-link/linked-code.bin').read_bytes()
        for a,pos in table.items():
            n = fs[a]['end']-a
            chunk = code[pos:pos+n]
            assert chunk==v.va_bytes(data,a,n)
            print('dependency',hex(a),pos,n,v.sha(chunk))
    d = HERE.parent/'RE-002-node115-vendor-census'
    record = json.loads((d/'census.json').read_bytes())['records'][119]
    a = record['start']
    assert a==0x2eabb50 and record['end']==fs[a]['end']==a+398 and 'to_hex_raw' in record['symbol']
    raw = (d/'bodies.bin').read_bytes()[51492:51492+398]
    assert v.sha(raw)==record['source_body_sha256']
    t = v.va_bytes(data,a,398)
    slots = record['relocations']
    result = v.bp.compare(raw,t,slots)
    assert result['relocation_qualified'] and v.masked_hits(data,raw,slots)==[a]
    dest = [a+r['offset']+4+struct.unpack_from('<i',t,r['offset'])[0] for r in slots]
    assert dest[0]==dest[1] and v.va_bytes(data,dest[0],16)==b'0123456789abcdef'
    print('hex',hex(a),result['raw_equal_bytes'],398-4*len(slots),*[hex(x) for x in dest])


def measure(data,fs,a,result,proof):
    name,body,slots,helpers,src,cie,fde = result
    n = len(body)
    row = fs[a]
    assert row['section']=='.text' and row['lsda'] is None and row['end']==a+n
    code = bytearray(body)
    direct = {}
    for r,d in zip(slots,proof['targets'],strict=True):
        i = r['offset']
        assert r['width']==4 and r['addend']==-4 and body[i:i+4]==bytes(4)
        struct.pack_into('<i',code,i,d-a-i-4)
        if r['kind']==9:
            assert body[i-2:i]==b'\xff\x15' and proof['relative']==0x2eabb50
        if r['kind']==4 and d not in direct:
            assert body[i-1]==0xe8
            b,rs = helpers[r['symbol']]
            t = v.va_bytes(data,d,fs[d]['end']-d)
            mask = v.mask_of(rs)
            diffs = None if len(b)!=len(t) else [j for j in range(len(t)) if j not in mask and b[j]!=t[j]]
            direct[d] = dict(size=len(b),target_size=len(t),body_sha256=v.sha(b),
                             mask=[r['offset'] for r in rs],unmasked_diffs=diffs)
            print('same build',hex(d),len(b),len(t),diffs)
    code = bytes(code)
    target = v.va_bytes(data,a,n)
    assert target==code and v.masked_hits(data,code,[])==[a]
    before,actual,lits,neg = v.check(data,a,body,slots)
    assert actual==proof['targets'] and lits==(3 if n==412 else 0)
    count = n-4*len(slots)
    assert neg==dict(bit_flip_sites=count,bit_flips_rejected=count,
                     reloc_shifts_rejected=len(slots),truncation_rejected=1)
    assert not v.bp.compare(body,v.va_bytes(data,a+1,n),slots)['relocation_qualified']
    for r in slots:
        bad = bytearray(code)
        bad[r['offset']] ^= 1
        assert bad!=target and v.bp.compare(body,bad,slots)['relocation_qualified']
    assert frame(data,row,'cie')==cie
    moved = bytearray(fde)
    struct.pack_into('<Ii',moved,4,row['fde']+4-row['cie'],a-row['fde']-8)
    assert frame(data,row,'fde')==moved
    print(hex(a),v.sha(body),before['raw_equal_bytes'],count,len(slots),v.sha(code),n,len(cie),len(fde))
    return dict(start=a,end=a+n,symbol=name,slots=slots,proof=proof,helpers=direct,
                source_frame=src,source_fde=fde.hex(),target_frame=row,cie=cie.hex(),placed_fde=moved.hex(),
                object_sha256=v.sha(body),target_body_sha256=v.sha(code),before=before,controls=neg),code


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('dirs',nargs=2,type=Path)
    ap.add_argument('--write',action='store_true')
    ap.add_argument('--register',action='store_true')
    args = ap.parse_args()
    assert args.dirs[0].resolve()!=args.dirs[1].resolve()
    built = rebuild(args.dirs[0])
    assert built==rebuild(args.dirs[1])
    data = v.load_target()
    print(v.TARGET_SHA256)
    fs = extents(data)
    blind = bytearray(data)
    text = v.TextView(data)
    base = data.index(text.blob)-text.va
    for n,pair in PAIRS.items():
        for a in pair:
            blind[base+a:base+a+n] = bytes(n)
    proofs = {a:p for i in range(2) for a,p in predict(bytes(blind),fs,i,built)}
    existing = reg.load()['windows']
    records,windows,placed = [],[],b''
    for n,pair in PAIRS.items():
        name,b,slots = built[n][:3]
        assert v.masked_hits(data,b,slots)==pair
        for a in pair:
            item,code = measure(data,fs,a,built[n],proofs[a])
            other = pair[1-pair.index(a)]
            wrong = bytearray(b)
            for r,d in zip(slots,proofs[other]['targets'],strict=True):
                i = r['offset']
                struct.pack_into('<i',wrong,i,d-a-i-4)
            assert wrong!=code and v.bp.compare(b,wrong,slots)['relocation_qualified']
            assert not v.masked_hits(data,wrong,[])
            records.append(item)
            old, = [w for w in existing if w['target']=='node115' and w['start']<a+n and w['end']>a]
            if old.get('placement_evidence')==PACKET+'/records.json':
                old = old['prior_candidate']
            assert old['id']==f'node115-fp-i3925-vaults-ser-{a:x}' and old['component']=='vaults'
            assert old['start']==a and old['end']==a+n and old['target_body_sha256']==v.sha(code)
            src = old['source']
            assert src['body_sha256']==v.sha(b) and Path(src['path']).read_bytes()[src['offset']:src['offset']+n]==b
            source = dict(path=PACKET+'/placed.bin',encoding='binary',offset=len(placed),length=n,body_sha256=v.sha(code))
            w = dict(old,source=source,prior_candidate=old,placement_evidence=PACKET+'/records.json',
                     boundary_basis='Complete .text FDE, two Rust STT_FUNC builds, erased placement and CIE/FDE replay')
            del w['relocations']
            windows.append(w)
            placed += code
    dependencies(data,fs,{a for rec in records for a in rec['helpers']})
    print('two builds, four erased writers, all crossed bindings and wrong fields rejected')
    doc = dict(target_sha256=v.TARGET_SHA256,records=records)
    files = {'records.json':(json.dumps(doc,indent=1)+'\n').encode(),'placed.bin':placed}
    for path,b in files.items():
        if args.write:
            (HERE/path).write_bytes(b)
        saved = (HERE/path).read_bytes()
        if path=='records.json':
            assert lib['stable'](json.loads(saved))==lib['stable'](json.loads(b))
        else:
            assert saved==b
    if args.register:
        reg.replace_windows(windows,evidence={PACKET+'/'+k:v.sha((HERE/k).read_bytes()) for k in files})


if __name__=='__main__':
    main()
