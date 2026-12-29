#!/usr/bin/env python3
"""Offline static target checks and tests of authored Rust; never runs target code."""
import hashlib, io, json, os, struct, subprocess, sys
from pathlib import Path
import capstone
from elftools.elf.elffile import ELFFile
HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]
os.chdir(ROOT)
sys.path.insert(0,str(ROOT/'tools'))
from elf_index import sections
from fde_extents import eh_frame_records
PIN='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START,END=0x169de60,0x169df77
BUILD=ROOT/'work/worker32/dynamic-word-tail'
def need(ok,msg):
    if not ok: raise ValueError(msg)
def sha(x): return hashlib.sha256(x).hexdigest()
def only(items):
    items=list(items);need(len(items)==1, f'unique record: {len(items)}');return items[0]
def reject(fn,*args):
    try: fn(*args)
    except (ValueError,struct.error): return
    raise AssertionError('corruption accepted')
def run(args,**kw):return subprocess.run(args,check=True,**kw)
cs=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
cs.detail=True
# Selected dataflow facts read directly from the original instructions. The
# full digest/FDE/CFG checks below cover the body outside these anchors too.
FACTS={0x169de7a:'89d3',0x169de7c:'0fcb',0x169de7e:'488b6f10',
0x169de82:'483b2f',0x169de9e:'420f1144280c',0x169dea4:'420f110428',
0x169dea9:'42895c281c',0x169deae:'48ffc5',0x169deb1:'49896f10',
0x169deb9:'4c8d701f',0x169debd:'49c1ee05',0x169decb:'83e31f',
0x169ded3:'480f44d8',0x169df19:'4983fe01',0x169df22:'480f44d3',
0x169df26:'4a8d3422',0x169df2a:'483b3424',0x169df2e:'7733',
0x169df03:'4983c420',0x169df07:'49ffce'}
def check_body(body):
    need(len(body)==END-START,'body extent')
    ins=list(cs.disasm(body,START));need(sum(i.size for i in ins)==len(body),'complete decoding')
    boundaries={i.address for i in ins}
    for va,h in FACTS.items():need(body[va-START:va-START+len(bytes.fromhex(h))]==bytes.fromhex(h),f'fact {va:x}')
    edges=[]
    for i in ins:
        if i.mnemonic.startswith('j'):
            dest=i.operands[0].imm;need(dest in boundaries,'CFG branch boundary')
            edges.append([i.address,dest])
    need(ins[-1].mnemonic=='call' and any(i.mnemonic=='ret' for i in ins),'return and panic exits')
    return ins,edges

def fresh(folder):
    candidates=[]
    for p in folder.glob('bridge_tail_context.libbridge_tail.*.o'):
        e=ELFFile(io.BytesIO(p.read_bytes()));syms=e.get_section_by_name('.symtab')
        for s in syms.iter_symbols():
            if 'append_dynamic_bytes' in s.name and s['st_info']['type']=='STT_FUNC' and s['st_size']:
                sec=e.get_section(s['st_shndx'])
                need(s['st_value']==0 and s['st_size']==sec['sh_size'],'complete source section')
                rel=e.get_section_by_name('.rela'+sec.name)
                fields=[]
                for r in rel.iter_relocations():
                    sym=syms.get_symbol(r['r_info_sym'])
                    at=r['r_offset'];need(sec.data()[at:at+4]==bytes(4),'unmodified compiler field')
                    item={'offset':at,'kind':r['r_info_type'],'addend':r['r_addend'],'symbol':sym.name}
                    if isinstance(sym['st_shndx'],int):
                        dst=e.get_section(sym['st_shndx'])
                        item.update(section=dst.name,section_sha256=sha(dst.data()),section_length=len(dst.data()))
                    fields.append(item)
                candidates.append((sec.data(),fields))
    return only(candidates)

def main():
    BUILD.mkdir(parents=True,exist_ok=True)
    with (BUILD/'build.log').open('w') as f:run(['bash',str(HERE/'build.sh')],stdout=f,stderr=subprocess.STDOUT)
    raw=(ROOT/'artifacts/node/115/hl-node').read_bytes()
    need(sha(raw)==PIN,'target SHA256')
    elf=ELFFile(io.BytesIO(raw));secs=list(elf.iter_sections())
    def get(va,n):
        sec=only(s for s in secs if s['sh_type']!='SHT_NOBITS' and s['sh_addr']<=va and va+n<=s['sh_addr']+s['sh_size'])
        return sec.data()[va-sec['sh_addr']:va-sec['sh_addr']+n]
    _,fdes=eh_frame_records(raw,sections(raw))
    fde=only(f for f in fdes if f['start']==START);need(fde['end']==END,'FDE')
    body=get(START,END-START)
    need(sha(body)=='183bcbb575c638d3101dad812ea73b34591f579a27eefb710659484e7b31c175','original body digest')
    ins,edges=check_body(body)
    relsec=elf.get_section_by_name('.rela.dyn');rels=list(relsec.iter_relocations())
    dynsyms=elf.get_section(relsec['sh_link'])
    refs=[]
    for i in ins:
        for op in i.operands:
            if op.type==capstone.x86.X86_OP_MEM and op.mem.base==capstone.x86.X86_REG_RIP:
                dest=i.address+i.size+op.mem.disp
                r=only(r for r in rels if r['r_offset']==dest)
                row={'instruction':i.address,'bytes':bytes(i.bytes).hex(),'mnemonic':i.mnemonic,'operand_va':dest,'relocation_kind':r['r_info_type']}
                if r['r_info_type']==8:
                    row['destination']=r['r_addend']
                    if i.mnemonic=='call':
                        f=only(f for f in fdes if f['start']==r['r_addend'])
                        row.update(end=f['end'],body_sha256=sha(get(f['start'],f['end']-f['start'])))
                    else:
                        row['location_tail']=get(dest+8,16).hex()
                else:row['import']=dynsyms.get_symbol(r['r_info_sym']).name
                refs.append(row)
    need(len(refs)==5,'five helper/data references')
    need([r['destination'] for r in refs if r.get('operand_va')==0x64e2160]==[0x169c890]*2,'growth call bindings')
    need(any(r.get('import')=='memcpy' for r in refs),'memcpy import')
    # Decode complete caller before accepting the branch boundary/xref.
    caller=only(f for f in fdes if f['start']==0x169df80)
    caller_bytes=get(caller['start'],caller['end']-caller['start'])
    caller_ins=list(cs.disasm(caller_bytes,caller['start']))
    need(sum(i.size for i in caller_ins)==len(caller_bytes),'complete caller decode')
    xref=only(i for i in caller_ins if i.mnemonic=='jmp' and i.operands[0].type==capstone.x86.X86_OP_IMM and i.operands[0].imm==START)
    source,fields=fresh(BUILD/'1');source2,fields2=fresh(BUILD/'2')
    need((source,fields)==(source2,fields2),'two builds differ')
    need(len(source)!=len(body),'update comparison: extents now match')
    need(len(fields)==5,'source field count')
    # Field mappings describe semantic callees only. Unequal complete bodies
    # are never shifted, padded, normalized, or registered as aligned matches.
    for f in fields:
        if 'grow_one' in f['symbol']:f['target_role']='growth helper 0x169c890; source helper extent differs'
        elif f['symbol']=='memcpy':f['target_role']='import memcpy at slot 0x64df508'
        elif 'slice_index_order_fail' in f['symbol'] or 'slice_index_fail' in f['symbol']:f['target_role']='slice bounds failure; see target call binding'
        else:f['target_role']='panic metadata/source location; address identity unresolved'
    for va in FACTS:
        altered=bytearray(body);altered[va-START]^=1;reject(check_body,bytes(altered))
    reject(check_body,body[:-1])
    reject(lambda b:need(sha(b)==PIN,'digest'),raw[:-1])
    # Rust behavioral tests run with the standard allocator, separately from
    # the static allocator-call-shape comparison object.
    lib=BUILD/'libsemantics.rlib';exe=BUILD/'semantics';abi=BUILD/'libabi.rlib';tail=BUILD/'libtail.rlib'
    run(['rustc','+1.95.0','--edition=2021','--crate-type','rlib','--crate-name','bridge_tail',str(HERE/'implementation.rs'),'-o',str(tail)])
    run(['rustc','+1.95.0','--edition=2021','--crate-type','rlib','--crate-name','node115_bridge_request_abi','src/node115-bridge-request-abi/src/lib.rs','-o',str(abi)])
    run(['rustc','+1.95.0','--edition=2021','--crate-type','rlib','--crate-name','node115_bridge_word_flatten','src/node115-bridge-word-flatten/src/lib.rs','-o',str(lib)])
    run(['rustc','+1.95.0','--edition=2021',str(HERE/'collector.rs'),'--extern',f'node115_bridge_word_flatten={lib}','--extern',f'node115_bridge_request_abi={abi}','--extern',f'bridge_tail={tail}','-o',str(exe)])
    output=subprocess.check_output([str(exe)],text=True)
    cases=lengths=withdrawals=0
    for line in output.splitlines():
        fields_line=line.split()
        if fields_line[0]=='case':
            n,prefix,spare=map(int,fields_line[1:4]);got=bytes.fromhex(fields_line[4])
            data=bytes((i*73+n*19)%256 for i in range(n))
            expected=b''.join(bytes([0x90+i])*32 for i in range(prefix))
            expected+=n.to_bytes(32,'big')+data+bytes((-n)%32)
            need(got==expected,'semantic case')
            # Expected bytes use byte-stream framing, independent of Rust's
            # word loop. Reject a changed length, data/pad, or missing tail.
            reject(lambda x:need(x==expected,'mutation'),got[:-1])
            altered=bytearray(got);altered[prefix*32+31]^=1
            reject(lambda x:need(x==expected,'length mutation'),bytes(altered))
            if n:
                altered=bytearray(got);altered[prefix*32+32]^=1
                reject(lambda x:need(x==expected,'payload mutation'),bytes(altered))
            cases+=1
        elif fields_line[0]=='withdrawal':
            n=int(fields_line[1]);got=bytes.fromhex(fields_line[2])
            a=bytes((n+i)%256 for i in range(20));b=bytes((n-i)%256 for i in range(20))
            expected=(160).to_bytes(32,'big')+bytes(12)+a+bytes(12)+b
            expected+=bytes(24)+bytes([n])*8+bytes(24)+bytes([255-n])*8
            expected+=(17).to_bytes(32,'big')+b'requestWithdrawal'+bytes(15)
            need(got==expected,'composed withdrawal');withdrawals+=1
        else:
            n=int(fields_line[1]);got=bytes.fromhex(fields_line[2]);need(got==(n&0xffffffff).to_bytes(32,'big'),'length projection');lengths+=1
    need(cases==4128 and lengths==9 and withdrawals==256,'fixture denominator')
    result={'target_sha256':PIN,'target_start':START,'target_end':END,'target_body_sha256':sha(body),'fde':fde,
      'instruction_count':len(ins),'cfg_edges':edges,'dataflow_facts':{hex(k):v for k,v in FACTS.items()},'target_references':refs,
      'caller':{'fde':caller,'body_sha256':sha(caller_bytes),'xref':xref.address,'bytes':bytes(xref.bytes).hex()},
      'source_length':len(source),'source_sha256':sha(source),'source_relocations':fields,'two_builds_equal':True,
      'comparison':'extent-mismatch; no aligned-byte denominator and no normalization',
      'semantic_cases':cases,'composed_withdrawals':withdrawals,'second_appends':cases,'length_projection_cases':lengths,
      'static_rejection_controls':len(FACTS)+2,'semantic_output_sha256':sha(output.encode()),
      'tools':{'capstone':capstone.__version__,'rustc':subprocess.check_output(['rustc','+1.95.0','--version'],text=True).strip()}}
    results={'records.json':json.dumps(result,indent=2)+'\n','fresh.hex':source.hex()+'\n'}
    for name,data in results.items():
        if '--record' in sys.argv:(HERE/name).write_text(data, encoding="utf-8")
        need((HERE/name).read_text(encoding="utf-8")==data,'stale '+name)
    print(f'PASS node115 {PIN}: complete {len(body)}-byte target helper, {len(ins)} instructions, {len(refs)} helper/data references')
    print(f'PASS two fresh builds: {len(source)} bytes; extent mismatch vs {len(body)}, retained without aligned credit')
    print(f'PASS {cases} independent byte-stream fixtures, {cases} second appends, {lengths} length-width controls, {withdrawals} composed withdrawals, {len(FACTS)+2} static rejection controls')
    print('Static-only captured artifact; authored Rust tests only; no signing, emulation, or gates.')
if __name__=='__main__':main()
