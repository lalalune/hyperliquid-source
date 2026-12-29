#!/usr/bin/env python3
"""MIT. Static FDE/CIE comparison for four previously rebuilt staking functions."""
import hashlib, importlib.util, json, os, struct, subprocess, sys, tempfile
from pathlib import Path
sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SOURCE = HERE.parent / 'RE-008-node115-staking-identity-batch-5'
spec = importlib.util.spec_from_file_location('staking5', SOURCE / 'verify.py')
m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
b = m.base
spec2 = importlib.util.spec_from_file_location('lsda_census', HERE.parent/'RE-002-node115-elf-relro-lsda/census.py')
lsmod = importlib.util.module_from_spec(spec2); spec2.loader.exec_module(lsmod)
sha = lambda x: hashlib.sha256(x).hexdigest()
u32 = lambda x, p: struct.unpack_from('<I', x, p)[0]
i32 = lambda x, p: struct.unpack_from('<i', x, p)[0]
def run(args, cwd=ROOT):
    return subprocess.check_output(args, cwd=cwd, text=True, stderr=subprocess.STDOUT)
def record(data, p):
    n = u32(data,p); assert n not in (0,0xffffffff)
    return data[p:p+4+n]
def rels(obj, section):
    return {at:(info & 0xffffffff, obj.symbols[info>>32], add)
            for h in obj.heads if h[1]==4 and h[7]==section
            for at,info,add in struct.iter_unpack('<QQq',obj.body(h))}
def norm(raw, spans):
    out = bytearray(raw)
    for at,n in spans:
        assert 0 <= at <= at+n <= len(out), 'mask outside record'
        out[at:at+n] = bytes(n)
    return bytes(out)
def comparison(a, c, spans):
    return dict(target_hex=a.hex(), compiled_hex=c.hex(), target_size=len(a), compiled_size=len(c),
                raw_equal=a==c, differing_offsets=[i for i in range(min(len(a),len(c))) if a[i]!=c[i]],
                masks=spans, normalized_equal=len(a)==len(c) and norm(a,spans)==norm(c,spans))
def frames(obj, sec):
    idx=obj.names.index('.eh_frame'); data=obj.body(obj.heads[idx]); rr=rels(obj,idx)
    p=0; found=[]
    while p<len(data) and u32(data,p):
        raw=record(data,p); cid=u32(raw,4)
        if cid and p+8 in rr:
            kind,sym,add=rr[p+8]
            if sym[2]==sec:
                assert kind==2 and sym[3]+add==0
                cp=p+4-cid
                found.append((p,raw,cp,record(data,cp),rr))
        p+=len(raw)
    assert len(found)==1
    return found[0]
def main():
    node=b.Node(); m.batch_4.check_slots(node); m.check_data(node)
    hdr=next(s for s in node.sections if s['name']=='.eh_frame_hdr'); hv=hdr['address']
    assert node.read(hv,4)==bytes([1,0x1b,3,0x3b])
    table={hv+a:hv+c for a,c in struct.iter_unpack('<ii',node.read(hv+12,8*u32(node.read(hv+8,4),0)))}
    registry=json.loads((ROOT/'research/byte-windows/fp-staking.json').read_text(encoding="utf-8"))['windows']
    output=[]; builds=[]
    with tempfile.TemporaryDirectory(prefix='.replay-',dir=HERE) as tmp:
        tmp=Path(tmp); (tmp/'probe.rs').write_bytes((SOURCE/'probe.rs').read_bytes())
        cmd=['rustc','+1.95.0',*b.FLAGS,'probe.rs','-o','libp.rlib']
        for _ in range(2):
            run(cmd,tmp); builds.append((tmp/'libp.rlib').read_bytes())
        assert builds[0]==builds[1], 'repeat build differs'
        objects=[b.Object(raw) for raw in b.members(builds[0])]
        for name,(start,end,plan) in b.FUNCTIONS.items():
            hits=[o for o in objects if o.function(name)]; assert len(hits)==1
            obj=hits[0]; code, reloc=obj.function(name); target=node.read(start,end-start)
            assert len(code)==len(target)==end-start
            b.check_bindings(name,target,reloc)
            masks=[(at,4) for at,kind,add,sym in reloc]
            assert norm(code,masks)==norm(target,masks)
            sym=next(s for s in obj.symbols if s[0]==name); assert sym[3]==0
            p,fr,cp,cie,rr=frames(obj,sym[2])
            tf=table[start]; tr=record(node.read(tf,256),0); tc=tf+4-u32(tr,4); tcie=record(node.read(tc,256),0)
            assert tf+8+i32(tr,8)==start and u32(tr,12)==u32(fr,12)==len(code)
            assert u32(fr,8)==0
            fmask=[(4,4),(8,4)]; cmask=[]; personality=None; lsda=None
            assert cie[8]==tcie[8]==1
            aug=cie[9:cie.index(0,9)].decode(); assert aug==tcie[9:tcie.index(0,9)].decode()
            if aug=='zPLR':
                assert cie[14:18]==tcie[14:18]==bytes([1,0x78,16,7])
                assert cie[18]==tcie[18]==0x9b and cie[23:25]==tcie[23:25]==bytes([0x1b,0x1b])
                cmask=[(19,4)]; kind,ps,add=rr[cp+19]; assert kind==2 and add==0
                slot=tc+19+i32(tcie,19)
                assert ps[0]=='DW.ref.rust_eh_personality'
                pr=rels(obj,ps[2]); assert set(pr)=={ps[3]}
                pk,psym,pa=next(iter(pr.values())); assert pk==1 and psym[0]=='rust_eh_personality' and pa==0
                personality=dict(compiled_symbol=ps[0], compiled_reference_symbol=psym[0], target_slot=hex(slot), target_function=hex(node.relative(slot)))
                assert fr[16]==tr[16]==4
                kind,ls,add=rr[p+17]; assert kind==2
                lsbytes=obj.body(obj.heads[ls[2]])[ls[3]+add:]
                assert not rels(obj,ls[2]), 'LSDA relocations need interpretation'
                lsva=tf+17+i32(tr,17)
                consumed,sites,types,padding=lsmod.decode(lsbytes,0,len(lsbytes))
                assert consumed==len(lsbytes) and not types
                assert all(a+n<=len(code) and (pad==0 or pad<len(code)) for a,n,pad,act,seq in sites)
                lsda=dict(target_va=hex(lsva), compiled_section=obj.names[ls[2]], compiled_offset=ls[3]+add, decoded_call_sites=sites, type_slots=types, trailing_padding=padding, comparison=comparison(node.read(lsva,len(lsbytes)),lsbytes,[]))
                fmask.append((17,4))
            else:
                assert aug=='zR' and fr[16]==tr[16]==0
            row=next(w for w in registry if w['start']==start)
            assert sha(target)==row['target_body_sha256']
            output.append(dict(name=name,registry_id=row['id'],start=hex(start),end=hex(end),symbol=name,
                object_sha256=sha(obj.data), object_section=obj.names[sym[2]],body=comparison(target,code,masks),
                target_fde_va=hex(tf),target_cie_va=hex(tc),object_fde_offset=p,object_cie_offset=cp,
                cie_augmentation=aug,fde=comparison(tr,fr,fmask),cie=comparison(tcie,cie,cmask),
                personality=personality,lsda=lsda,relocation_bindings=[list(x) for x in reloc]))
    controls=0
    for row in output:
        pairs=[row['body'],row['fde'],row['cie']]
        if row['lsda']: pairs.append(row['lsda']['comparison'])
        for pair in pairs:
            assert pair['normalized_equal']
            a=bytes.fromhex(pair['target_hex']); c=bytes.fromhex(pair['compiled_hex']); masks=pair['masks']
            hidden={i for at,n in masks for i in range(at,at+n)}
            for i in range(len(c)):
                if i in hidden: continue
                changed=bytearray(c); changed[i]^=1
                assert norm(a,masks)!=norm(changed,masks)
                controls+=1
            assert not comparison(a,c[:-1],masks)['normalized_equal']; controls+=1
    inputs=[SOURCE/'probe.rs',ROOT/'tools/elf_index.py',ROOT/'tools/fde_extents.py',HERE.parent/'RE-002-node115-elf-relro-lsda/census.py']
    inputs += [HERE.parent/f'RE-008-node115-staking-identity-batch-{i}/verify.py' for i in range(1,6)]
    result=dict(target_sections=[{k:v for k,v in sec.items() if k in ('name','address','offset','size')} for sec in node.sections if sec['name'] in ('.text','.eh_frame','.eh_frame_hdr','.gcc_except_table','.rela.dyn')],input_sha256={str(p.relative_to(ROOT)):sha(p.read_bytes()) for p in inputs}, controls_rejected=controls,target_sha256=b.TARGET,source=str((SOURCE/'probe.rs').relative_to(ROOT)),source_sha256=sha((SOURCE/'probe.rs').read_bytes()),
                compile_command=cmd,repeat_build_equal=True,archive_sha256=sha(builds[0]),records=output,
                versions=dict(rustc=run(['rustc','+1.95.0','-vV']),python=sys.version,readelf=run(['readelf','--version']).splitlines()[0]))
    dest=HERE/'measurements.json'
    if '--write' in sys.argv: dest.write_text(json.dumps(result,indent=2)+'\n', encoding="utf-8")
    else:
        expected=json.loads(dest.read_text(encoding="utf-8")); actual=json.loads(json.dumps(result))
        # The rlib's Rust metadata embeds the temporary build directory. All
        # selected ELF object hashes and raw comparisons remain mandatory.
        expected.pop('archive_sha256'); actual.pop('archive_sha256')
        assert expected==actual, 'measurements differ'
    for r in output: print(r['name'], 'FDE normalized:',r['fde']['normalized_equal'],'CIE normalized:',r['cie']['normalized_equal'],'LSDA raw:',r['lsda']['comparison']['raw_equal'] if r['lsda'] else 'absent')
    print('Single-byte and truncation controls rejected:',controls)
if __name__=='__main__': main()
