#!/usr/bin/env python3
"""Static target authentication + authored Rust tests; never executes captured code."""
import hashlib, importlib.util, io, json, struct, subprocess, sys
from pathlib import Path
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile
P = Path(__file__).resolve().parent
ROOT = P.parents[2]
WORK = ROOT / 'work/worker32-r8/replay'
SOURCE = ROOT / 'src/node115-bridge-word-flatten/src/token_word_writer.rs'
DIGEST = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
sys.path.insert(0, str(ROOT / 'tools'))
from elf_index import sections
from fde_extents import eh_frame_records

def sha(b): return hashlib.sha256(b).hexdigest()
def run(args, **kw): return subprocess.run(args, cwd=ROOT, check=True, capture_output=True, **kw).stdout

def static():
    data = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
    assert sha(data) == DIGEST
    secs = sections(data)
    def get(va,n):
        s, = [s for s in secs if s['type'] != 8 and s['address'] <= va and va+n <= s['address']+s['size']]
        o=s['offset']+va-s['address'];return data[o:o+n]
    cies,fdes=eh_frame_records(data,secs)
    selected = [f for f in fdes if f['start'] in (0x169df80,0x169e1d0,0x169e5a0,0x169de60,0x169c890)]
    assert len(selected)==5
    assert next(f for f in selected if f['start']==0x169df80)['end']==0x169e1c4
    md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True
    body=get(0x169df80,580)
    ins=list(md.disasm(body,0x169df80));assert sum(i.size for i in ins)==len(body)
    table=get(0x47b754,28)
    destinations=[0x47b754+x for x in struct.unpack('<7i',table)]
    assert destinations == [0x169e02c,0x169e082,0x169dfb3,0x169dfd4,0x169dfd4,0x169e139,0x169dfb3]
    elf=ELFFile(io.BytesIO(data));rela=elf.get_section_by_name('.rela.dyn')
    reloc={r['r_offset']:r for r in rela.iter_relocations()}
    refs=[];edges=[]
    for i in ins:
        if i.mnemonic.startswith('j') or i.mnemonic=='call': edges.append([hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str])
        for op in i.operands:
            if op.type==3 and i.reg_name(op.mem.base)=='rip':
                va=i.address+i.size+op.mem.disp
                r=reloc.get(va);binding=None
                if r is not None:
                    symbol=elf.get_section(rela['sh_link']).get_symbol(r['r_info_sym']).name
                    binding={'type':r['r_info_type'],'addend':r['r_addend'],'symbol':symbol}
                refs.append({'site':hex(i.address),'va':hex(va),'binding':binding})
    incoming=[]
    for start in (0x169e1d0,0x169e5a0):
        f=next(f for f in selected if f['start']==start)
        for i in md.disasm(get(start,f['end']-start),start):
            if i.mnemonic in ('call','jmp') and i.op_str=='0x169df80': incoming.append([hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str])
    assert len(incoming)==2
    record={'target_sha256':DIGEST,'body_sha256':sha(body),'file_offset':hex(0x169cf80),
            'fdes':selected,'callee_and_caller_hashes':{hex(f['start']):sha(get(f['start'],f['end']-f['start'])) for f in selected},'table_hex':table.hex(),'dispatch':[hex(x) for x in destinations],
            'edges':edges,'rip_references':refs,'incoming':incoming}
    asm='\n'.join(f'{i.address:08x}  {i.bytes.hex():<32} {i.mnemonic} {i.op_str}'.rstrip() for i in ins)+'\n'
    return record,asm,body,destinations

def fixtures(dest):
    cases=[]
    for n in list(range(130))+[255,256,257,511,512,513,1024]:
        b=bytes((i*73+n)%256 for i in range(n))
        for tag in (1,2,6):
            for cap in (0,1,8):cases.append((tag,cap,b))
    for n in range(21):
        b=bytes(0x80 if i==n else 0 for i in range(20))
        cases.append((0,0,b))
    for n in range(257):
        b=bytes(1 << (n%8) if i==n//8 else 0 for i in range(32))
        for tag in (3,4):cases.append((tag,n%3,b))
    for tag in (3,4):cases.append((tag,0,b'\xff'*32))
    for tag in (7,8,9):cases.append((tag,0,b''))
    cases.extend([(5,0,b'\x00'),(5,0,b'\x01')])
    def oracle(tag,b):
        out=b'\xa5'*32
        if tag>6:return 'err:'+out.hex()
        edge=dest[tag]
        if edge==0x169e02c:out+=bytes(12)+b
        elif edge==0x169dfd4:out+=b[::-1]
        elif edge==0x169e139:out+=bytes(31)+b
        elif edge==0x169e082:
            # Instruction-derived loop: final chunk uses len&31, or 32.
            count=(len(b)+31)>>5
            for i in range(count):
                size=(len(b)&31 or 32) if i==count-1 else 32
                out+=b[i*32:i*32+size]+bytes(32-size)
        elif edge==0x169dfb3:
            # Callee spy, intentionally not native dynamic encoding.
            out+=b'\xd2'*24+len(b).to_bytes(8,'big')
            for i in range(0,len(b),32):out+=b[i:i+32]+b'\xee'*(32-len(b[i:i+32]))
        else:raise AssertionError(edge)
        return 'ok:'+out.hex()
    inp=''.join(f'{tag} {cap} {b.hex() or "-"}\n' for tag,cap,b in cases).encode()
    return inp,[oracle(tag,b) for tag,cap,b in cases]

def compile_rs(src,out,obj=False):
    args=['rustc','--edition=2021','--crate-name','bridge_word_writer','-C','opt-level=3','-C','overflow-checks=yes',
          '--remap-path-prefix',str(ROOT)+'=.',str(src),'-o',str(out)]
    if obj:args+=['--crate-type=lib','--emit=obj']
    run(args)

def comparison(path):
    raw=path.read_bytes();elf=ELFFile(io.BytesIO(raw));symtab=elf.get_section_by_name('.symtab')
    sym,=[s for s in symtab.iter_symbols() if 'append_token_words' in s.name and s['st_info']['type']=='STT_FUNC']
    idx=sym['st_shndx'];section=elf.get_section(idx);code=section.data()[sym['st_value']:sym['st_value']+sym['st_size']]
    rel=[]
    for sec in elf.iter_sections():
        if sec['sh_type']=='SHT_RELA' and sec['sh_info']==idx:
            for r in sec.iter_relocations():
                rel.append({'offset':r['r_offset'],'type':r['r_info_type'],'addend':r['r_addend'],
                            'symbol':elf.get_section(sec['sh_link']).get_symbol(r['r_info_sym']).name,
                            'symbol_section': str(elf.get_section(sec['sh_link']).get_symbol(r['r_info_sym'])['st_shndx'])})
    return {'object_sha256':sha(raw),'body_sha256':sha(code),'source_bytes':len(code),'target_bytes':580,
            'mode':'extent-mismatch' if len(code)!=580 else 'unplaced-object','relocations':rel},code

def main():
    WORK.mkdir(parents=True,exist_ok=True)
    record,asm,body,dest=static()
    assert record==json.loads((P/'records.json').read_text(encoding="utf-8"))
    assert asm==(P/'observations.asm').read_text(encoding="utf-8")
    # Integrity controls use the exact recorded full-body digest, not masked bytes.
    for n in range(len(body)):
        altered=bytearray(body);altered[n]^=1;assert sha(altered)!=record['body_sha256']
    assert sha(body[:-1])!=record['body_sha256']
    for n in range(7):
        altered=dest.copy();altered[n]+=1;assert altered!=dest
    compile_rs(P/'harness.rs',WORK/'a.o',True);compile_rs(P/'harness.rs',WORK/'b.o',True)
    assert (WORK/'a.o').read_bytes()==(WORK/'b.o').read_bytes()
    comp,code=comparison(WORK/'a.o')
    assert comp==json.loads((P/'comparison.json').read_text(encoding="utf-8"))
    assert code==bytes.fromhex((P/'fresh.hex').read_text(encoding="utf-8"))
    compile_rs(P/'driver.rs',WORK/'driver')
    inp,expected=fixtures(dest)
    actual=run([str(WORK/'driver')],input=inp).decode().splitlines()
    assert actual==expected
    source=SOURCE.read_text(encoding="utf-8");driver=(P/'driver.rs').read_text(encoding="utf-8")
    mutants=[('address-offset','word[12..].copy_from_slice(address);','word[..20].copy_from_slice(address);'),
             ('limb-order','limbs.iter().rev()','limbs.iter()'),
             ('padding','word[..chunk.len()].copy_from_slice(chunk);','word[32-chunk.len()..].copy_from_slice(chunk);'),
             ('empty-fixed','for chunk in bytes.chunks(32) {','if bytes.is_empty() { output.push([0;32]); } for chunk in bytes.chunks(32) {'),
             ('dynamic-edge','=> append_dynamic(output, bytes),','=> { let _ = (append_dynamic, bytes); },')]
    counts={}
    for name,old,new in mutants:
        assert source.count(old)==1,(name,old)
        m=WORK/(name+'.rs');m.write_text(source.replace(old,new), encoding="utf-8")
        d=WORK/(name+'-driver.rs')
        d.write_text(driver.replace('include!("harness.rs");',f'#[path = "{m}"]\nmod token_word_writer;'), encoding="utf-8")
        exe=WORK/name;compile_rs(d,exe)
        observed=run([str(exe)],input=inp).decode().splitlines()
        count=sum(a!=b for a,b in zip(observed,expected));assert len(observed)==len(expected) and count>0
        counts[name]=count
    print(json.dumps({'cases':len(expected),'mutant_rejections':counts,'body_byte_controls':len(body),
                      'truncation_controls':1,'table_controls':7,'comparison':comp},indent=2))
if __name__=='__main__': main()
