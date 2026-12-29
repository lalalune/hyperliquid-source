#!/usr/bin/env python3
"""MIT. Fresh offline Rust build; static ELF comparison; never executes either ELF."""
import argparse, hashlib, io, json, os, pathlib, struct, subprocess, tempfile
from elftools.elf.elffile import ELFFile
import elftools
P=pathlib.Path(__file__).resolve().parent
R=P.parents[2]
SHA='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START=0x4228080
SIZE=649

def sha(b): return hashlib.sha256(b).hexdigest()
def need(b,why):
    if not b: raise AssertionError(why)
def diff(a,b):
    return {'sizes':[len(a),len(b)],'equal':a==b,'different_offsets':[i for i in range(max(len(a),len(b))) if a[i:i+1]!=b[i:i+1]]}
def masked(b,ranges):
    b=bytearray(b)
    for start,length in ranges: b[start:start+length]=bytes(length)
    return bytes(b)
def elf(b): return ELFFile(io.BytesIO(b))
def read(e,va,size):
    s,=[s for s in e.iter_sections() if s['sh_addr']<=va and va+size<=s['sh_addr']+s['sh_size'] and s['sh_type']!='SHT_NOBITS']
    off=va-s['sh_addr'];return s.data()[off:off+size]
def frame(e,start):
    sec=e.get_section_by_name('.eh_frame');data=sec.data();base=sec['sh_addr'];pos=0;cies={};found=[]
    while pos<len(data):
        n=struct.unpack_from('<I',data,pos)[0]
        if not n:break
        need(n!=0xffffffff and pos+4+n<=len(data),'bounded 32-bit record')
        raw=data[pos:pos+4+n];cid=struct.unpack_from('<I',raw,4)[0]
        if not cid: cies[base+pos]=raw
        else:
            begin=base+pos+8+struct.unpack_from('<i',raw,8)[0]
            if begin==start:
                cv=base+pos+4-cid;cie=cies[cv]
                # This packet deliberately admits only the observed zR CIE, not LSDA/personality encodings.
                need(cie[8:12]==b'\x01zR\x00','CIE version and zR augmentation')
                need(cie[12:17]==bytes.fromhex('017810011b'),'CIE alignments, return register, pcrel sdata4 encoding')
                need(raw[16]==0,'empty FDE augmentation')
                found.append({'va':hex(base+pos),'file_offset':sec['sh_offset']+pos,'section_offset':pos,
                    'cie_va':hex(cv),'cie_file_offset':sec['sh_offset']+cv-base,'raw_hex':raw.hex(),
                    'cie_hex':cie.hex(),'range':struct.unpack_from('<I',raw,12)[0],
                    'program_hex':raw[17:].hex(),'lsda':None,'personality':None})
        pos+=4+n
    need(len(found)==1,'unique FDE at bound function');return found[0]
def hdr(e,start,fde):
    s=e.get_section_by_name('.eh_frame_hdr');b=s.data();need(b[:4]==bytes.fromhex('011b033b'),'header encoding')
    n=struct.unpack_from('<I',b,8)[0]
    rows=[]
    for i in range(n):
        a,f=struct.unpack_from('<ii',b,12+i*8)
        if s['sh_addr']+a==start:
            need(s['sh_addr']+f==int(fde['va'],16),'header FDE binding')
            rows.append({'index':i,'file_offset':s['sh_offset']+12+i*8,'raw_hex':b[12+i*8:20+i*8].hex()})
    need(len(rows)==1,'unique header row');return rows[0]
def compare(target,compiled):
    need(sha(target)==SHA,'target digest')
    te,se=elf(target),elf(compiled)
    syms={s['st_value']:(s.name,s['st_size']) for s in se.get_section_by_name('.symtab').iter_symbols() if s['st_info']['type']=='STT_FUNC' and s['st_size']}
    va,=[v for v,(n,z) in syms.items() if 'nonce_probe11nonce_check' in n]
    need(syms[va][1]==SIZE,'compiled full extent')
    tb,sb=read(te,START,SIZE),read(se,va,SIZE)
    calls=[];masks=[]
    for offset,dest,token in [(0x193,0x4551530,'16binary_search_by'),(0x246,0x450c430,'Iterator$GT$8try_fold')]:
        need(tb[offset]==sb[offset]==0xe8,'direct call opcode')
        td=START+offset+5+struct.unpack_from('<i',tb,offset+1)[0]
        sd=va+offset+5+struct.unpack_from('<i',sb,offset+1)[0]
        need(td==dest and token in syms[sd][0],'callee binding')
        masks.append((offset+1,4));calls.append({'opcode_offset':offset,'target_va':hex(td),'compiled_va':hex(sd),'compiled_symbol':syms[sd][0]})
    need(masked(tb,masks)==masked(sb,masks),'body outside call displacement fields')
    tf,sf=frame(te,START),frame(se,va)
    need(tf['range']==sf['range']==SIZE,'FDE range')
    tr,sr=bytes.fromhex(tf['raw_hex']),bytes.fromhex(sf['raw_hex'])
    fm=[(4,4),(8,4)] # CIE backreference and pcrel initial location; no CFI/range masks.
    norm=diff(masked(tr,fm),masked(sr,fm))
    cie=diff(bytes.fromhex(tf['cie_hex']),bytes.fromhex(sf['cie_hex']))
    prog=diff(bytes.fromhex(tf['program_hex']),bytes.fromhex(sf['program_hex']))
    need(norm['equal'] and cie['equal'] and prog['equal'],'unwind equality')
    # Corruption controls exercise the exact equality predicates, including unmasked range and CFI.
    controls={}
    for name,index in [('range',12),('CFI',17),('record_length',0)]:
        bad=bytearray(sr);bad[index]^=1
        controls[name]=not diff(masked(tr,fm),masked(bad,fm))['equal']
    bad=bytearray(bytes.fromhex(sf['cie_hex']));bad[-1]^=1
    controls['CIE']=bytes.fromhex(tf['cie_hex'])!=bad
    bad=bytearray(sb);bad[0]^=1;controls['body_opcode']=masked(tb,masks)!=masked(bad,masks)
    controls['missing_call_mask']=masked(tb,masks[1:])!=masked(sb,masks[1:])
    try: frame(se,va+1)
    except AssertionError: controls['wrong_function_start']=True
    else: controls['wrong_function_start']=False
    controls['wrong_digest']=sha(target[:-1])!=SHA
    need(all(controls.values()),'all corruption controls rejected')
    return {'target_sha256':SHA,'component':'l1-shared','target_start':hex(START),'target_end':hex(START+SIZE),
        'compiled_elf_sha256':sha(compiled),'compiled_start':hex(va),'compiled_symbol':syms[va][0],
        'body':{'target_hex':tb.hex(),'compiled_hex':sb.hex(),'target_sha256':sha(tb),'compiled_sha256':sha(sb),
                'raw':diff(tb,sb),'normalization':{'fields':masks,'reason':'two decoded E8 rel32 call displacements; callee symbols checked, no code patched'},
                'normalized':diff(masked(tb,masks),masked(sb,masks)),'calls':calls},
        'target_fde':tf,'compiled_fde':sf,'raw_fde':diff(tr,sr),
        'fde_normalization':{'fields':fm,'reason':'CIE backreference and pcrel initial_location only'},
        'normalized_fde':norm,'raw_cie':cie,'raw_cfi_with_padding':prog,
        'target_header':hdr(te,START,tf),'compiled_header':hdr(se,va,sf),'controls':controls}
def main():
    ap=argparse.ArgumentParser();ap.add_argument('--write',action='store_true');a=ap.parse_args()
    env=dict(os.environ,CARGO_BUILD_JOBS='2');env.pop('RUSTFLAGS',None);env.pop('CARGO_ENCODED_RUSTFLAGS',None)
    cmd=['cargo','+1.95.0','build','--offline','--locked','--release','--jobs','2','--manifest-path',str(P/'harness/Cargo.toml')]
    with tempfile.TemporaryDirectory(prefix='.replay-',dir=P) as tmp:
        subprocess.run(cmd+['--target-dir',tmp],env=env,check=True,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
        result=compare((R/'artifacts/node/115/hl-node').read_bytes(),(pathlib.Path(tmp)/'release/nonce_probe').read_bytes())
    result['tools']={'rustc':subprocess.check_output(['rustc','+1.95.0','-vV'],text=True).strip(),
        'cargo':subprocess.check_output(['cargo','+1.95.0','--version'],text=True).strip(),
        'python':subprocess.check_output(['python3','--version'],text=True).strip(),'pyelftools':elftools.__version__,
        'readelf':subprocess.check_output(['readelf','--version'],text=True).splitlines()[0]}
    result['build']={'command':'cargo +1.95.0 build --offline --locked --release --jobs 2 --manifest-path '+str((P/'harness/Cargo.toml').relative_to(R))+' --target-dir <fresh packet-local temporary directory>',
        'RUSTFLAGS':'unset','CARGO_ENCODED_RUSTFLAGS':'unset','profile':{'opt-level':3,'lto':'thin','codegen-units':16,'overflow-checks':True},'captured_binary_executed':False}
    inputs=[P/'harness/Cargo.toml',P/'harness/Cargo.lock',P.parent/'RE-010-node115-nonce-check-identity/probe/src/main.rs']
    for base in ['src/node115-base/vendor/chrono-0.4.38','src/node-runtime/vendor/num-traits-0.2.19','src/node115-l1-block-number-precompile/vendor/autocfg-1.5.2']:
        inputs.extend(p for p in (R/base).rglob('*') if p.is_file())
    result['inputs_sha256']={str(p.relative_to(R)):sha(p.read_bytes()) for p in sorted(inputs)}
    out=P/'measurements.json'
    if a.write:out.write_text(json.dumps(result,indent=2)+'\n', encoding="utf-8")
    else:
        prior=json.loads(out.read_text(encoding="utf-8"))
        # Link layout and Rust symbol suffixes can vary with checkout location.
        for key in ['target_sha256','component','target_start','target_end','target_fde','target_header','inputs_sha256','build','controls']:
            need(prior[key]==result[key],'replayed invariant: '+key)
        for key in ['raw_cie','raw_cfi_with_padding','normalized_fde']:
            need(prior[key]==result[key],'replayed unwind result: '+key)
        masks=prior['body']['normalization']['fields']
        need(masked(bytes.fromhex(prior['body']['compiled_hex']),masks)==masked(bytes.fromhex(result['body']['compiled_hex']),masks),'rebuilt body outside call fields')
    print(json.dumps({k:result[k] for k in ['target_start','raw_fde','normalized_fde','raw_cie','raw_cfi_with_padding','controls']},indent=2))
if __name__=='__main__': main()
