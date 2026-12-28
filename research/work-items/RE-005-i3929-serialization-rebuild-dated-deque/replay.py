#!/usr/bin/env python3
"""Offline complete dated-deque composition; target is only read. No arguments required."""
import importlib.util, json, os, shutil, subprocess, sys
from pathlib import Path
import capstone
from elftools.elf.elffile import ELFFile
sys.dont_write_bytecode = True
HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]
OLD=HERE.parent/'RE-005-node115-serialization-upstream-seq-varint'
spec=importlib.util.spec_from_file_location('seq_rebuild',OLD/'rebuild.py')
b=importlib.util.module_from_spec(spec); spec.loader.exec_module(b)
WORK=ROOT/'work/i3929-dated-deque'

def run(cmd, **kw):
    r=subprocess.run(cmd, text=True, capture_output=True, **kw)
    if r.returncode: raise RuntimeError(f'{cmd}\n{r.stdout}\n{r.stderr}')
    return r.stdout

def build(n):
    ws=WORK/str(n)
    if ws.exists(): shutil.rmtree(ws)
    shutil.copytree(OLD/'harness',ws)
    b.make_fork(ws/'z_forks/bincode-fork',())
    p=ws/'encode/src/lib.rs'; s=p.read_text(encoding="utf-8")
    start=s.index('pub mod wire {'); end=s.index('\npub mod outer {',start)
    p.write_text(s[:start]+'pub mod wire {\n'+(HERE/'wire.rs').read_text(encoding="utf-8")+'\n}\n'+s[end:], encoding="utf-8")
    env=dict(os.environ,CARGO_BUILD_JOBS='2',CARGO_TARGET_DIR=str(ws/'target'),CARGO_HOME=str(ws/'home'))
    env.pop('RUSTFLAGS',None); env.pop('CARGO_ENCODED_RUSTFLAGS',None)
    run([*b.vdq.BUILD,'--jobs','2','-p','seq_encode'],cwd=ws,env=env)
    return ws,env,b.vdq.Elf((ws/'target/release/libseq_encode.so').read_bytes())

def uint(v):
    if v<251: return bytes([v])
    n=2 if v<65536 else 4 if v<2**32 else 8
    return bytes([{2:251,4:252,8:253}[n]])+v.to_bytes(n,'little')

def fixtures():
    out=[]
    # Independent Euclidean Gregorian formula, not the target's shifted-cycle implementation.
    dates=[(-262143,1),(-401,365),(-400,366),(-1,365),(0,1),(0,366),(1,1),
           (1900,60),(1969,365),(1970,1),(2000,60),(2000,366),(2100,60),(262142,365)]
    for year,ordinal in dates:
        for flags in (0,15):
            word=(year<<13)|(ordinal<<4)|flags
            y=year-1
            days=365*y+y//4-y//100+y//400+ordinal-719163
            for sec in (0,1,125,126,86399):
                for nano in (0,250,251,65535,65536,999999999,1999999999,4294967295):
                    t=days*86400+sec; wire=uint(t*2 if t>=0 else -2*t-1)+uint(nano)
                    for count,rotation in ((1,0),(3,1)):
                        out.append(f'{word} {sec} {nano} {wire.hex()} {count} {rotation} {uint(count).hex()}')
    for count in (0,2,7,250,251,65535,65536):
        out.append(f'{1970<<13|16} 0 0 0000 {count} {max(1,count//2)} {uint(count).hex()}')
    return '\n'.join(out)+'\n'

def qualify(ws,env):
    p=ws/'encode/Cargo.toml'; p.write_text(p.read_text(encoding="utf-8").replace('["cdylib"]','["cdylib", "rlib"]'), encoding="utf-8")
    dest=ws/'encode/src/bin'; dest.mkdir(exist_ok=True)
    (dest/'probe.rs').write_text((HERE/'probe.rs').read_text(encoding="utf-8"), encoding="utf-8")
    inputs=fixtures(); results={}
    for profile in ('debug','release'):
        cmd=['cargo','+1.95.0','build','--offline','--locked','--jobs','2','-p','seq_encode','--bin','probe']
        if profile=='release': cmd.append('--release')
        run(cmd,cwd=ws,env=env)
        results[profile]=run([str(ws/'target'/profile/'probe')],input=inputs).strip()
    original=(ws/'encode/src/lib.rs').read_text(encoding="utf-8")
    mutations={'old_standin':'let seconds = self.seconds();', 'century':'let century = y / 100;', 'epoch':'719_163', 'fraction':'self.f.encode(e)?;', 'zigzag':'zigzag.encode(e)?;'}
    replacements={'old_standin':'let seconds = self.d as i64 * 86400 + self.s as i64;', 'century':'let century = 0;', 'epoch':'719_162', 'fraction':'0u32.encode(e)?;', 'zigzag':'(seconds as u64).encode(e)?;'}
    for name,old in mutations.items():
        assert original.count(old)==1
        (ws/'encode/src/lib.rs').write_text(original.replace(old,replacements[name]), encoding="utf-8")
        run(['cargo','+1.95.0','build','--offline','--locked','--jobs','2','-p','seq_encode','--bin','probe'],cwd=ws,env=env)
        r=subprocess.run([str(ws/'target/debug/probe')],text=True,input=inputs,capture_output=True)
        assert r.returncode!=0 and 'wire fixture' in r.stderr, name
        results[name]='rejected by wire fixture'
    (ws/'encode/src/lib.rs').write_text(original, encoding="utf-8")
    container=ws/'z_forks/bincode-fork/src/features/impl_alloc.rs'
    saved=container.read_text(encoding="utf-8")
    start=saved.index('impl<T> Encode for VecDeque<T>')
    end=saved.index('impl<Context, T> Decode<Context> for Vec<T>',start)
    selected=saved[start:end]
    for name,old,new in (
        ('missing_count','crate::enc::encode_slice_len(encoder, self.len())?;',''),
        ('ignored_error','item.encode(encoder)?;','let _ = item.encode(encoder);'),
        ('reverse_rows','for item in self.iter()','for item in self.iter().rev()')):
        assert selected.count(old)==1
        container.write_text(saved[:start]+selected.replace(old,new)+saved[end:], encoding="utf-8")
        run(['cargo','+1.95.0','build','--offline','--locked','--jobs','2','-p','seq_encode','--bin','probe'],cwd=ws,env=env)
        r=subprocess.run([str(ws/'target/debug/probe')],text=True,input=inputs,capture_output=True)
        assert r.returncode!=0 and 'panicked' in r.stderr,name
        results[name]='rejected by composed probe'
    container.write_text(saved, encoding="utf-8")
    results['fixtures_sha256']=b.sha(inputs.encode())
    return results

def main():
    WORK.mkdir(parents=True,exist_ok=True)
    for path,digest in json.loads((HERE/'provenance.json').read_text(encoding="utf-8"))['inputs'].items():
        assert b.sha((ROOT/path).read_bytes())==digest, path
    data,secs,rows=b.base.load_target()
    ends={r['start']:r['end'] for r in rows}
    md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    observations=[]
    for va,size in [(0x5826990,385),(0x4eca830,290),(0x5822910,640),(0x5821f30,679),(0x5963a10,142),(0x4e09fe0,534)]:
        size=ends[va]-va
        code=b.read_va(data,secs,va,size)
        ins=list(md.disasm(code,va)); assert sum(i.size for i in ins)==size
        boundaries={i.address for i in ins}
        edges=[{'at':hex(i.address),'op':i.mnemonic,'to':i.op_str} for i in ins if i.mnemonic=='call' or i.mnemonic.startswith('j')]
        for e in edges:
            if e['op'].startswith('j') and e['to'].startswith('0x'):
                assert int(e['to'],16) in boundaries
        observations.append(dict(start=hex(va),end=hex(ends[va]),sha256=b.sha(code),edges=edges))
        if va in (0x5826990,0x4eca830):
            asm='\n'.join(f'{i.address:x} {i.bytes.hex():24} {i.mnemonic} {i.op_str}'.rstrip() for i in ins)+'\n'
            out=HERE/f'{va:x}.asm'
            if '--record' in sys.argv: out.write_text(asm, encoding="utf-8")
            else: assert out.read_text(encoding="utf-8")==asm
    builds=[build(0),build(1)]
    reports=[]
    dt_destination=None
    controls={}
    for va,parts in [(0x5826990,['VecDeque']), (0x4eca830,['wire','Dt','encode'])]:
        target=b.read_va(data,secs,va,ends[va]-va)
        fs=b.functions(builds[0][2],parts)
        if dt_destination is not None:
            names={n for n,k,v,z in builds[0][2].symbols() if v==dt_destination and k==2}
            fs=[f for f in fs if f[0] in names]
        print(f'{va:#x}: candidate sizes {[len(body) for _,body,_ in fs]}')
        # Disambiguate VecWriter from SizeWriter by complete body size.
        choices=[f for f in fs if len(f[1])==len(target)]
        if len(choices)!=1: choices=sorted(fs,key=lambda f:(abs(len(f[1])-len(target)),f[0]))[:1]
        assert len(choices)==1
        name,body,rel=choices[0]
        other=[f for f in b.functions(builds[1][2],parts) if f[0]==name]
        assert other==[(name,body,rel)],'two builds differ'
        comparison=b.compare(body,target,rel) if len(body)==len(target) else {'extent_mismatch':True}
        elf=builds[0][2]
        source_start=next(v for n,k,v,z in elf.symbols() if n==name and k==2)
        source_calls=[]
        for i in md.disasm(body,source_start):
            if i.mnemonic=='call' and i.op_str.startswith('0x'):
                dst=int(i.op_str,16)
                names=sorted(n for n,k,v,z in elf.symbols() if v==dst and k==2)
                source_calls.append(dict(offset=i.address-source_start,destination=hex(dst),symbols=names))
        target_calls=[e for e in next(o for o in observations if o['start']==hex(va))['edges'] if e['op']=='call']
        if va==0x5826990:
            assert comparison['relocation_qualified']
            assert len(source_calls)==len(target_calls)==3
            assert [e['to'] for e in target_calls]==['0x5822910','0x4eca830','0x5963a10']
            assert any('varint_encode_u64' in n for n in source_calls[0]['symbols'])
            assert any('wire..Dt' in n for n in source_calls[1]['symbols'])
            assert any('reserve' in n for n in source_calls[2]['symbols'])
            dt_destination=int(source_calls[1]['destination'],16)
            mask={r['offset']+i for r in rel for i in range(4)}
            rejected=0
            for off in range(len(body)):
                if off in mask: continue
                bad=bytearray(body); bad[off]^=1
                assert not b.compare(bytes(bad),target,rel)['relocation_qualified']
                rejected+=1
            controls['unmasked_byte_corruptions_rejected']=rejected
            for r in rel:
                bad=bytearray(target);bad[r['offset']]^=1
                decoded=[i.op_str for i in md.disasm(bytes(bad),va) if i.mnemonic=='call']
                assert decoded != [e['to'] for e in target_calls]
            controls['masked_call_corruptions_rejected']=len(rel)
        with (builds[0][0]/'target/release/libseq_encode.so').open('rb') as stream:
            parsed=ELFFile(stream); section=parsed.get_section_by_name('.rela.text')
            symbols=parsed.get_section(section['sh_link'])
            raw={r['r_offset']-source_start:r for r in section.iter_relocations()
                 if source_start<=r['r_offset']<source_start+len(body)}
            for r in rel:
                entry=raw[r['offset']]; symbol=symbols.get_symbol(entry['r_info_sym'])
                r['symbol']=symbol.name; r['symbol_value']=hex(symbol['st_value'])
        reports.append(dict(target=hex(va),target_bytes=len(target),source_bytes=len(body),symbol=name,
                            source_sha256=b.sha(body),relocations=rel,source_calls=source_calls,target_calls=target_calls,comparison=comparison))
        out=HERE/f'{va:x}-compiled.hex'
        if '--record' in sys.argv: out.write_text(body.hex()+'\n', encoding="utf-8")
        else: assert bytes.fromhex(out.read_text(encoding="utf-8"))==body
    assert any(e['at']=='0x4e0a149' and e['to']=='0x5826990' for e in observations[-1]['edges'])
    result=dict(target_sha256=b.base.SHA256,observations=observations,comparisons=reports,qualification=qualify(builds[0][0],builds[0][1]),controls=controls)
    if '--record' in sys.argv: (HERE/'results.json').write_text(json.dumps(result,indent=2)+'\n', encoding="utf-8")
    else: assert json.loads((HERE/'results.json').read_text(encoding="utf-8"))==result
    print(json.dumps(result['qualification'],indent=2))
    print('PASS: deterministic builds, complete comparisons, byte/call corruptions, composed boundary/error controls')
if __name__=='__main__': main()
