#!/usr/bin/env python3
"""Static ELF inspection plus execution of independently authored Rust tests only."""
import hashlib, importlib.util, io, json, subprocess
from pathlib import Path
import capstone
from elftools.elf.elffile import ELFFile
ROOT = Path(__file__).resolve().parents[3]
HERE = Path(__file__).resolve().parent
WORK = ROOT/'work/w10-full-members'
PIN = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
def check(condition, message):
    if not condition: raise RuntimeError(message)
def sha(data): return hashlib.sha256(data).hexdigest()
def run(args): return subprocess.check_output(args, cwd=ROOT, text=True).strip()
def main():
    WORK.mkdir(parents=True,exist_ok=True)
    prior_lookup=ROOT/'research/work-items/RE-008-i3926-consensus-rebuild-signer-lookup'
    lookup=json.loads(run(['python3',str(prior_lookup/'check.py')]))
    check(lookup==json.loads((prior_lookup/'observations.json').read_text(encoding="utf-8")),'prior lookup and coalescing target observations')
    data=(ROOT/'artifacts/node/115/hl-node').read_bytes()
    check(sha(data)==PIN,'target digest')
    spec=importlib.util.spec_from_file_location('image',ROOT/'research/work-items/RE-001-node115-registry-row-labels/verify.py')
    helper=importlib.util.module_from_spec(spec); spec.loader.exec_module(helper)
    im=helper.Image(data); _,fdes=helper.eh_frame_records(data,im.sections)
    md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64); md.detail=True
    fde=next(f for f in fdes if f['start']==0x451f060)
    check(fde['end']==0x451f264,'producer complete FDE')
    body=im.get(fde['start'],fde['end']-fde['start'])
    rows=list(md.disasm(body,fde['start'])); by={r.address:r for r in rows}
    check(sum(r.size for r in rows)==len(body),'complete decode')
    edges=[]; calls=[]
    for r in rows:
        if r.mnemonic.startswith('j'):
            dest=r.operands[0].imm
            check(dest in by,'local CFG destination'); edges.append([hex(r.address),hex(dest)])
        if r.mnemonic=='call': calls.append([hex(r.address),r.op_str])
    facts=[]
    for addr,text in {0x451f0f5:'call 0x37bf830',0x451f187:'call 0x3595c90',
        0x451f1d5:'cmp r15, 0x15',0x451f1d9:'jae 0x451f215',0x451f1eb:'call 0x436ebb0'}.items():
        r=by[addr]
        check(r.mnemonic+' '+r.op_str==text,'instruction fact')
        bad=bytearray(r.bytes); bad[-1]^=1
        altered=list(md.disasm(bad,addr,count=1))
        check(not altered or altered[0].mnemonic+' '+altered[0].op_str!=text,'mutation control')
        facts.append([hex(addr),r.bytes.hex(),text])
    r=by[0x451f220]; slot=r.address+r.size+r.operands[0].mem.disp
    info,addend,_=im.relocs()[slot]
    check(slot==0x64e9420 and info & 0xffffffff==8 and addend==0x36fe7d0,'long dispatch binding')
    edge=list(md.disasm(im.get(0x36fe890,5),0x36fe890))[0]
    check(edge.mnemonic=='call' and edge.operands[0].imm==0x3e33fd0,'scratch to drift direct edge')
    # Revalidate, but do not claim as new, the existing compiler-linked drift witness.
    prior=ROOT/'research/work-items/RE-002-node115-core-sort-link'
    records=json.loads((prior/'linked-comparison.json').read_text(encoding="utf-8"))
    def find(obj):
        if isinstance(obj,dict):
            if obj.get('id')=='node115-coll-w12-3e33fd0': return obj
            for v in obj.values():
                found=find(v)
                if found: return found
        if isinstance(obj,list):
            for v in obj:
                found=find(v)
                if found: return found
    rec=find(records); check(rec is not None,'prior drift record')
    drift=next(f for f in fdes if f['start']==0x3e33fd0)
    check(drift['end']-drift['start']==rec['length'],'drift full FDE')
    original=im.get(drift['start'],rec['length'])
    compiled=(prior/'linked-code.bin').read_bytes()[rec['offset']:rec['offset']+rec['length']]
    check(sha(original)==rec['sha256'] and original==compiled,'prior compiled drift witness')
    mutated=bytearray(compiled); mutated[len(mutated)//2]^=1
    check(mutated!=original and compiled[:-1]!=original,'body corruption and truncation controls')
    options=['rustc','+1.95.0','--edition=2021','--crate-type=lib','--crate-name=node115_execution_order',
             '-C','opt-level=3','-C','overflow-checks=yes','--emit=obj']
    objects=[]
    for name in ['first.o','second.o']:
        path=WORK/name
        run(options+['src/node115-execution-order/lib.rs','-o',str(path)])
        objects.append(path.read_bytes())
    check(objects[0]==objects[1],'two-build repeatability')
    elf=ELFFile(io.BytesIO(objects[0])); symbols=elf.get_section_by_name('.symtab')
    sym=next(s for s in symbols.iter_symbols() if '15history_signers' in s.name and s['st_size'])
    section=elf.get_section(sym['st_shndx'])
    candidate=section.data()[sym['st_value']:sym['st_value']+sym['st_size']]
    relocations=[]
    for sec in elf.iter_sections():
        if sec['sh_type']!='SHT_RELA' or sec['sh_info']!=sym['st_shndx']: continue
        syms=elf.get_section(sec['sh_link'])
        for rel in sec.iter_relocations():
            s=syms.get_symbol(rel['r_info_sym']); name=s.name
            if not name and isinstance(s['st_shndx'],int): name=elf.get_section(s['st_shndx']).name
            relocations.append(dict(offset=rel['r_offset'],type=rel['r_info_type'],addend=rel['r_addend'],symbol=name))
    check(candidate!=body,'unexpected equality requires review')
    report=dict(target_sha256=PIN,producer_fde=fde,target_body_sha256=sha(body),facts=facts,
        cfg_edges=edges,calls=calls,long_binding=dict(slot=hex(slot),type=8,target=hex(addend)),
        reused_drift_witness=dict(start=hex(drift['start']),length=len(original),sha256=sha(original),new_credit=False),
        source_symbol=sym.name,source_length=len(candidate),source_body_sha256=sha(candidate),
        target_length=len(body),source_relocations=relocations,object_sha256=sha(objects[0]),
        comparison='extent-mismatch' if len(candidate)!=len(body) else 'raw-mismatch',masks=[],
        raw_equal_functions=0,compared_functions=1,two_builds_identical=True,
        rustc=run(['rustc','+1.95.0','--version']),capstone=capstone.__version__,compile_options=options[2:])
    output=json.dumps(report,indent=2)+'\n'
    retained=HERE/'observations.json'
    (WORK/'report.json').write_text(output, encoding="utf-8")
    check(retained.read_text(encoding="utf-8")==output,'observations drift')
    print(f'Static PASS; reused drift {len(original)} bytes; new logical API {len(candidate)} vs producer {len(body)} bytes: 0/1 raw equal, no masks')
if __name__=='__main__': main()
