"""RE-010 #3925. Typed MessagePack tracker with three erased writer FDEs."""
import argparse
import io
import json
from pathlib import Path
import runpy
import struct

import capstone
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
PACKET = 'research/work-items/'+HERE.name
base = runpy.run_path(str(HERE.parent/'RE-010-i3925-vaults-typed-tracker/check.py'))
v,reg,extents,frame = (base[k] for k in ('v','reg','extents','frame'))
# field wrapper, two SubAccount rows, first and second collector extents
REGIONS = {0x274c780:(0x2cea8c0,0x274c270,0x274bfc0,3639,1270),
           0x366bfa0:(0x3d348d0,0x366b850,0x366b9f0,3639,1270),
           0x4d6e720:(0x5677f60,0x4d6df50,0x4d6e440,3805,1438)}
N = 301


def build(i):
    directory = Path(f'work/v26/e{i}/x86_64-unknown-linux-gnu/release')
    obj = base['objects'](directory)
    exe = (directory/'trading_state_encoders_bin').read_bytes()
    tab = ELFFile(io.BytesIO(exe)).get_section_by_name('.symtab')
    fs = extents(exe)
    variants = {}
    for sym,(b,rs) in obj.items():
        if base['TRACKER'] not in sym or len(b)!=N:
            continue
        s, = tab.get_symbol_by_name(sym)
        a = s['st_value']
        f = fs[a]
        assert s['st_size']==N==f['end']-a and f['lsda'] is None
        assert v.bp.compare(b,v.va_bytes(exe,a,N),rs)['relocation_qualified']
        sizes = []
        for r in rs:
            y, = tab.get_symbol_by_name(r['symbol'])
            k = y['st_size']
            sizes.append(k)
            if r['kind']==2:
                r['rodata_bytes'] = v.va_bytes(exe,y['st_value'],k).hex()
        assert sizes[0] not in variants
        variants[sizes[0]] = b,rs,sizes,frame(exe,f,'cie'),frame(exe,f,'fde')
    assert set(variants)=={713,309}
    b,rs,sz,cie,fde = variants[713]
    other,slots,alt,_,_ = variants[309]
    fields = lambda rr: [(r['offset'],r['kind'],r['addend'],r['rodata_bytes']) for r in rr]
    assert b==other and fields(rs)==fields(slots)
    assert sz==[713,713,20,1270,2270,21,1270,1005] and alt==[309,309,20,551,2270,21,551,1005]
    return b,rs,cie,fde


def predict(blob,fs,a):
    wrapper,borrowed,owned,n,m = REGIONS[a]
    md = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    md.detail = True
    assert all(v.va_bytes(blob,x,N)==bytes(N) for x in REGIONS)

    def size(x):
        return fs[x]['end']-x

    def refs(x):
        for i in md.disasm(v.va_bytes(blob,x,size(x)),x):
            if 'rip' in i.op_str:
                yield i.address,i.address+i.size+i.disp
            elif i.mnemonic in ('call','jmp') and i.operands[0].type==capstone.CS_OP_IMM:
                dst = i.operands[0].imm
                if not x<=dst<fs[x]['end']:
                    yield i.address,dst

    def calls(x):
        return [int(op,16) for _,_,mn,op in md.disasm_lite(v.va_bytes(blob,x,size(x)),x)
                if mn=='call' and op.startswith('0x')]

    w = list(refs(wrapper))
    assert size(wrapper)==92 and (wrapper+60,a) in w
    assert v.va_bytes(blob,w[0][1],19)==b'sub_account_tracker'
    row = list(refs(borrowed))
    map_fn,array_fn,key,string_fn = [d for _,d in row[:4]]
    assert v.va_bytes(blob,key,1)==b'n' and w[1][1]==string_fn
    assert size(map_fn)==size(array_fn) and size(map_fn) in (713,735)
    pool = b''.join(base['KEYS'])
    section = ELFFile(io.BytesIO(blob)).get_section_by_name('.rodata')
    raw = section.data()
    hits,pos = [],0
    while (pos:=raw.find(pool,pos))>=0:
        hits.append(section['sh_addr']+pos)
        pos += 1
    assert len(hits)==8
    p = min(hits,key=lambda x:abs(x-key))
    candidates = {k:[x for x,f in fs.items() if f['section']=='.text' and size(x)==k] for k in (n,m)}
    first, = [x for x in candidates[n] if calls(x).count(borrowed)==3 and calls(x).count(owned)==5]
    first_calls = calls(first)
    second, = [x for x in candidates[m] if len(set(calls(x)))>=7 and set(calls(x))<=set(first_calls)]
    second_calls = calls(second)
    assert first_calls[0]==second_calls[0]==array_fn
    destinations = [map_fn,array_fn,p,string_fn,first,p+len(base['KEYS'][0]),string_fn,second]
    print(hex(a),hex(wrapper+60),hex(p),len(candidates[n]),hex(first),len(candidates[m]),hex(second))
    return dict(wrapper=w,row=row,pools=hits,first_calls=first_calls,second_calls=second_calls,
                first_candidates=len(candidates[n]),second_candidates=len(candidates[m]),targets=destinations)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--register',action='store_true')
    ap.add_argument('--write',action='store_true')
    args = ap.parse_args()
    data = v.load_target()
    print(v.TARGET_SHA256)
    b,rs,cie,fde = build(1)
    assert (b,rs,cie,fde)==build(2)
    assert v.masked_hits(data,b,rs)==list(REGIONS)
    fs = extents(data)
    section = v.TextView(data)
    base_off = data.index(section.blob)-section.va
    blank = bytearray(data)
    for a in REGIONS:
        blank[base_off+a:base_off+a+N] = bytes(N)
    proofs = {a:predict(bytes(blank),fs,a) for a in REGIONS}
    # Separate dependency evidence for the map, array and string writers.
    linked = (HERE.parent/'RE-002-node115-rmp-encode-link/linked-code.bin').read_bytes()
    offsets = [(2542,3255,6364),(15787,16791,23567),(26564,27299,30522)]
    for proof,positions in zip(proofs.values(),offsets,strict=True):
        for j,pos in zip((0,1,3),positions,strict=True):
            addr = proof['targets'][j]
            size = fs[addr]['end']-addr
            chunk = linked[pos:pos+size]
            assert chunk==v.va_bytes(data,addr,size)
            print('dependency',hex(addr),pos,size,v.sha(chunk))
    placed,rows,windows = b'',[],[]
    existing = reg.load()['windows']
    for a,proof in proofs.items():
        f = fs[a]
        assert f['end']==a+N and f['section']=='.text' and f['lsda'] is None
        moved = bytearray(fde)
        struct.pack_into('<Ii',moved,4,f['fde']+4-f['cie'],a-f['fde']-8)
        assert cie==frame(data,f,'cie') and moved==frame(data,f,'fde')
        target = v.va_bytes(data,a,N)
        for x,q in proofs.items():
            trial = bytearray(b)
            for r,d in zip(rs,q['targets'],strict=True):
                i = r['offset']
                assert r['addend']==-4 and b[i:i+4]==bytes(4)
                assert r['kind']==2 or (r['kind']==4 and b[i-1]==0xe8)
                struct.pack_into('<i',trial,i,d-i-a-4)
            assert v.bp.compare(b,trial,rs)['relocation_qualified']
            if x==a:
                code = bytes(trial)
                assert code==target and v.masked_hits(data,code,[])==[a]
            else:
                assert trial!=target and not v.masked_hits(data,trial,[])
        before,actual,lits,neg = v.check(data,a,b,rs)
        assert actual==proof['targets'] and lits==2
        assert neg==dict(bit_flip_sites=269,bit_flips_rejected=269,reloc_shifts_rejected=8,truncation_rejected=1)
        assert not v.bp.compare(b,v.va_bytes(data,a+1,N),rs)['relocation_qualified']
        for r in rs:
            bad = bytearray(code)
            bad[r['offset']] ^= 1
            assert bad!=target
        print(hex(a),before['raw_equal_bytes'],269,len(rs),N,len(cie),len(fde),v.sha(code))
        rows.append(dict(start=a,end=a+N,frame=f,proof=proof,placed_fde=moved.hex(),cie=cie.hex(),
                         before=before,controls=neg,placed_sha256=v.sha(code)))
        old, = [w for w in existing if w['target']=='node115' and w['start']<a+N and w['end']>a]
        if old.get('placement_evidence')==PACKET+'/records.json':
            old = old['prior_candidate']
        assert old['id']==f'node115-fp-ser5-vaults-{a:x}' and old['component']=='vaults'
        assert old['prior_candidate']['source']['body_sha256']==v.sha(b)
        assert old['start']==a and old['end']==a+N and old['target_body_sha256']==v.sha(code)
        source = dict(path=PACKET+'/placed.bin',encoding='binary',offset=len(placed),length=N,body_sha256=v.sha(code))
        row = dict(old,source=source,prior_candidate=old,placement_evidence=PACKET+'/records.json',
                   boundary_basis='Complete .text FDE, typed Rust tracker in two builds, erased placement and CIE/FDE comparison')
        del row['relocations']
        windows.append(row)
        placed += code
    doc = dict(target_sha256=v.TARGET_SHA256,object_sha256=v.sha(b),slots=rs,records=rows)
    files = {'placed.bin':placed,'records.json':(json.dumps(doc,indent=1, sort_keys=True)+'\n').encode()}
    for key,raw in files.items():
        if args.write:
            (HERE/key).write_bytes(raw)
        saved = (HERE/key).read_bytes()
        if key=='records.json':
            assert stable(saved)==stable(raw)
        else:
            assert raw==saved
    if args.register:
        reg.replace_windows(windows,evidence={PACKET+'/'+k:v.sha((HERE/k).read_bytes()) for k in files})


def stable(raw):
    import re
    doc = json.loads(raw)
    for field in doc['slots']:
        field['symbol'] = re.sub(r'[a-f0-9]{16,32}|(?<=\.llvm\.)\d+','<hash>',field['symbol'])
    return doc


if __name__=='__main__':
    main()
