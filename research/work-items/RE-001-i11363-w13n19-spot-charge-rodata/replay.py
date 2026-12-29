#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
import hashlib, io, json, subprocess, sys
from pathlib import Path
from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection
import capstone, elftools
P=Path(__file__).resolve().parent
R=P.parents[2]
W=R/'work/w13n19-spot-charge'
DIGEST='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
TEXT=b'could not convert perp usdc to spot'
VA=0x60e6b2
SOURCE='src/exchange/src/spot_deploy.rs'
def sha(b): return hashlib.sha256(b).hexdigest()
def run(args): return subprocess.check_output(args,cwd=R,stderr=subprocess.STDOUT,text=True)
def equal(a,b):
    if a!=b: raise AssertionError((a,b))
def reject(fn):
    try: fn()
    except AssertionError: return 1
    raise AssertionError('corruption accepted')
def hits(b,n):
    out=[];p=0
    while (p:=b.find(n,p))>=0:out.append(p);p+=1
    return out
def elf(p): return ELFFile(io.BytesIO(p.read_bytes()))
def main():
    W.mkdir(parents=True,exist_ok=True)
    focused=json.loads((P/'focused-records.json').read_text(encoding="utf-8"))
    equal(sha((R/SOURCE).read_bytes()),focused['source_sha256'])
    raw=(R/'artifacts/node/115/hl-node').read_bytes();equal(sha(raw),DIGEST)
    e=ELFFile(io.BytesIO(raw));ro=e.get_section_by_name('.rodata');rb=ro.data();off=VA-ro['sh_addr']
    equal(rb[off:off+35],TEXT)
    occurrences=[ro['sh_addr']+i for i in hits(rb,TEXT)];equal(occurrences,[VA,0x92a2cc])
    ts=e.get_section_by_name('.text'); start=0x2c57706;end=0x2c57723
    code=ts.data()[start-ts['sh_addr']:end-ts['sh_addr']]
    equal(sha(code),focused['code_sha256'])
    md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64);md.detail=True
    ins=list(md.disasm(code,start));equal(sum(i.size for i in ins),len(code))
    lea=ins[1];equal(lea.address,0x2c5770b)
    dest=lea.address+lea.size+lea.operands[-1].mem.disp;equal(dest,VA)
    equal(ins[0].operands[-1].imm,0xee);equal(ins[3].operands[-1].imm,35)
    controls=0
    for n in range(35):
        b=bytearray(TEXT);b[n]^=1;controls+=reject(lambda:equal(bytes(b),TEXT))
    for b in [TEXT[:-1],TEXT+b'\0',rb[off-1:off+34],rb[off+1:off+36]]:controls+=reject(lambda:equal(b,TEXT))
    import struct
    for wrong in [VA-1,VA+1,0x92a2cc]:
        b=bytearray(lea.bytes);struct.pack_into('<i',b,lea.disp_offset,wrong-lea.address-lea.size)
        i=next(md.disasm(bytes(b),lea.address));d=i.address+i.size+i.operands[-1].mem.disp
        controls+=reject(lambda:equal(d,VA))
    within=[];incoming=[]
    for rel in e.get_section_by_name('.rela.dyn').iter_relocations():
        if any(a<=rel['r_offset']<a+35 for a in occurrences):within.append(dict(rel.entry))
        if any(a<=rel['r_addend']<a+35 for a in occurrences):incoming.append(dict(rel.entry))
    equal(within,[])
    common=['rustc','+1.95.0','--edition=2021','-C','opt-level=3','--remap-path-prefix',str(R)+'=/repro']
    lib=W/'libexchange_spot_deploy.rlib'
    run(common+['--crate-type=rlib','--crate-name','exchange_spot_deploy',str(R/SOURCE),'-o',str(lib)])
    ext=['--extern','exchange_spot_deploy='+str(lib)]
    obj=W/'retain.o';linked=W/'retain'
    run(common+ext+['--emit=obj',str(P/'retain.rs'),'-o',str(obj)])
    run(common+ext+['-C','link-arg=-Wl,--emit-relocs',str(P/'retain.rs'),'-o',str(linked)])
    tests=W/'tests';run(common+ext+['--test',str(P/'retain.rs'),'-o',str(tests)])
    print(run([str(tests)]).strip())
    built=[]
    for path in [obj,linked]:
        be=elf(path);secs=list(be.iter_sections());locations=[];refs=[]
        for idx,s in enumerate(secs):
            if not s.name.startswith('.rodata'):continue
            for o in hits(s.data(),TEXT):locations.append((idx,o,s['sh_addr']+o))
        equal(len(locations),1)
        idx,o,addr=locations[0];s=secs[idx]
        for rs in secs:
            if not isinstance(rs,RelocationSection) or not rs['sh_info']:continue
            syms=secs[rs['sh_link']];owner=secs[rs['sh_info']]
            for rel in rs.iter_relocations():
                sym=syms.get_symbol(rel['r_info_sym'])
                if sym['st_shndx']!=idx or rel['r_info_type']!=2:continue
                d=sym['st_value']+rel['r_addend']+4
                wanted=o if path==obj else addr
                if not wanted<=d<wanted+35:continue
                record={'owner':owner.name,'site':rel['r_offset'],'type':2,'symbol':sym.name,'symbol_value':sym['st_value'],'addend':rel['r_addend'],'destination':d}
                if path==linked:
                    value=struct.unpack_from('<i',owner.data(),rel['r_offset']-owner['sh_addr'])[0]
                    equal(rel['r_offset']+4+value,d)
                equal(d,wanted)
                for delta in [-1,1]:controls+=reject(lambda:equal(d+delta,wanted))
                refs.append(record)
        assert refs
        st=be.get_section_by_name('.symtab');fn=next(x for x in st.iter_symbols() if x.name=='retain_charge')
        built.append({'kind':path.suffix or 'linked','section':s.name,'section_size':s['sh_size'],'section_flags':s['sh_flags'],'entry_size':s['sh_entsize'],'offset':o,'address':addr,'extent_end':addr+35,'payload':s.data()[o:o+35].hex(),'relocations':refs,'function_size':fn['st_size'],'suffix_occurrences':{str(n):[s['sh_addr']+i for i in hits(s.data(),TEXT[-n:])] for n in [4,7,12]}})
    result={'target_sha256':DIGEST,'source_sha256':focused['source_sha256'],'target_extent':[VA,VA+35],'file_offset':ro['sh_offset']+off,'target_occurrences':occurrences,'target_payload':TEXT.hex(),'target_code':code.hex(),'disassembly':[f'{i.address:x}: {i.bytes.hex()} {i.mnemonic} {i.op_str}' for i in ins],'within_relocations':within,'incoming_relocations':incoming,'builds':built,'controls_rejected':controls,'masks':[],'target_suffix_occurrences':{str(n):[ro['sh_addr']+i for i in hits(rb,TEXT[-n:])] for n in [4,7,12]},'tools':{'rustc':run(['rustc','+1.95.0','--version']).strip(),'ld':run(['ld','--version']).splitlines()[0],'python':sys.version.split()[0],'pyelftools':elftools.__version__,'capstone':capstone.__version__}}
    out=json.dumps(result,indent=2)+'\n';(W/'measurements.json').write_text(out, encoding="utf-8")
    if '--capture' in sys.argv:(P/'measurements.json').write_text(out, encoding="utf-8")
    else:equal(result,json.loads((P/'measurements.json').read_text(encoding="utf-8")))
    print('PASS: exact 35-byte extent; two target copies; object and linked PC32 relocations;',controls,'negative controls')
if __name__=='__main__':main()
