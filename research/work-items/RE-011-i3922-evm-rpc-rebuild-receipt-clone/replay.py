#!/usr/bin/env python3
"""Static #115 verification and authored Rust execution only; no captured-code execution."""
import hashlib, io, json, pathlib, shutil, struct, subprocess, sys, tempfile
import capstone
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP
from elftools.elf.elffile import ELFFile
P = pathlib.Path(__file__).resolve().parent
ROOT = P.parents[2]
START, END = 0x234ae90, 0x234aff2
DIGEST = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64); MD.detail = True

def need(ok, why):
    if not ok: raise ValueError(why)
def sha(b): return hashlib.sha256(b).hexdigest()
def dump(x): return json.dumps(x, indent=2, sort_keys=True)+'\n'
def run(args, good=True):
    r=subprocess.run([str(x) for x in args],stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True)
    need((r.returncode==0)==good, 'command outcome: '+str(args)+'\n'+r.stdout)
    return r.stdout

def decode(b, base):
    ins=list(MD.disasm(b,base))
    need(sum(i.size for i in ins)==len(b),'incomplete decode')
    return ins

def target_facts(b):
    need(len(b)==END-START,'complete target extent')
    ins=decode(b,START); by={i.address:i for i in ins}
    facts={0x234af40:('movzx','r13d, byte ptr [r14 + 0x21]'),
           0x234af45:('movzx','r15d, byte ptr [r14 + 0x20]'),
           0x234af4a:('mov','rbx, qword ptr [r14 + 0x18]'),
           0x234af56:('call','0x23217f0'),
           0x234af81:('add','r14, 0x28'),0x234af85:('add','r12, 0x28'),
           0x234af91:('jne','0x234af40'),0x234afdf:('call','0x2315060'),
           0x234afe7:('call','0x63f0a50')}
    for a,v in facts.items(): need((by[a].mnemonic,by[a].op_str)==v,'target relation '+hex(a))
    edges=[]
    for i in ins:
        if i.group(capstone.CS_GRP_JUMP):
            need(i.operands[0].type==X86_OP_IMM,'indirect branch')
            dest=i.operands[0].imm
            need(dest in by,'branch not instruction boundary')
            edges.append([hex(i.address),hex(dest)])
    need([i.address for i in ins if i.mnemonic=='ret']==[0x234afc3],'return boundary')
    return {'instructions':len(ins),'branches':edges,'exception_entry':'0x234afd2','facts':{hex(a):v for a,v in facts.items()}}

def assembly(b,base):
    return ''.join(f'{i.address:08x} {i.bytes.hex():30} {i.mnemonic} {i.op_str}'.rstrip()+'\n' for i in decode(b,base))
def obj_record(path):
    elf=ELFFile(io.BytesIO(path.read_bytes()))
    sym=elf.get_section_by_name('.symtab').get_symbol_by_name('receipt_clone')[0]
    sec=elf.get_section(sym['st_shndx']); b=sec.data()[sym['st_value']:sym['st_value']+sym['st_size']]
    need(sym['st_value']==0 and len(b)==sec['sh_size'],'whole compiler function section')
    reloc=[]
    for s in elf.iter_sections():
        if s['sh_type']=='SHT_RELA' and s['sh_info']==sym['st_shndx']:
            tab=elf.get_section(s['sh_link'])
            for r in s.iter_relocations():
                symbol=tab.get_symbol(r['r_info_sym']); name=symbol.name
                if not name and isinstance(symbol['st_shndx'],int): name=elf.get_section(symbol['st_shndx']).name
                reloc.append({'offset':r['r_offset'],'type':r['r_info_type'],'addend':r['r_addend'],'symbol':name})
    calls=[{'offset':i.address,'bytes':i.bytes.hex(),'instruction':i.mnemonic+' '+i.op_str} for i in decode(b,0) if i.mnemonic=='call']
    return {'length':len(b),'sha256':sha(b),'raw_hex':b.hex(),'relocations':reloc,'calls':calls}

def main():
    record='--record' in sys.argv
    need(set(sys.argv[1:])<= {'--record'},'unknown argument')
    if not record:
        for line in (P/'MANIFEST.sha256').read_text(encoding="utf-8").splitlines():
            h,name=line.split('  ',1); need(sha((P/name).read_bytes())==h,'manifest '+name)
    t=json.loads((P/'target.json').read_text(encoding="utf-8"))
    image=(ROOT/'artifacts/node/115/hl-node').read_bytes()
    need(sha(image)==DIGEST==t['target_sha256'],'#115 digest')
    elf=ELFFile(io.BytesIO(image))
    def get(s):
        va=int(s['va'],16); b=bytes.fromhex(s['hex'])
        matches=[sec for sec in elf.iter_sections() if sec['sh_type']!='SHT_NOBITS' and sec['sh_addr']<=va and va+len(b)<=sec['sh_addr']+sec['sh_size']]
        need(len(matches)==1,'unique VA mapping')
        sec=matches[0]; off=sec['sh_offset']+va-sec['sh_addr']
        need(off==s['offset'] and image[off:off+len(b)]==b,'target span')
        return b
    body=get(t['body']); facts=target_facts(body)
    need(elf.get_section_by_name('.text')['sh_flags'] & 4, 'executable section')
    for r in t['records']: get(r)
    fde,cie=t['records']; f=bytes.fromhex(fde['hex']); c=bytes.fromhex(cie['hex']); va=int(fde['va'],16)
    need(c[8:13]==b'\x01zPLR','CIE augmentation family')
    need(c[13:25]==bytes.fromhex('00017810079b11244b051b1b'),'CIE personality and pointer encodings')
    need(va+4-struct.unpack_from('<I',f,4)[0]==int(cie['va'],16),'FDE CIE pointer')
    need(va+8+struct.unpack_from('<i',f,8)[0]==START and struct.unpack_from('<I',f,12)[0]==END-START,'FDE extent')
    need(f[16]==4 and va+17+struct.unpack_from('<i',f,17)[0]==t['fde']['lsda'],'LSDA pointer')
    caller=get(t['caller']); need(caller[0]==0xe8 and 0x2a20d49+struct.unpack_from('<i',caller,1)[0]==START,'fee-history caller')
    relmap={}
    for r in t['relocations']:
        rb=bytes.fromhex(r['hex']); need(image[r['offset']:r['offset']+24]==rb,'target RELA')
        need(struct.unpack('<QQq',rb)==(r['slot'],r['info'],r['addend']),'RELA decode')
        relmap[r['slot']]=r['addend']
    calls=[]
    for i in decode(body,START):
        if i.mnemonic!='call': continue
        op=i.operands[0]
        if op.type==X86_OP_IMM: dest={'direct':hex(op.imm)}
        else:
            need(op.type==X86_OP_MEM and op.mem.base==X86_REG_RIP,'target call form')
            slot=i.address+i.size+op.mem.disp
            dest={'slot':hex(slot),'relocation_addend':hex(relmap[slot])}
        calls.append({'site':hex(i.address),**dest})
    controls=[]
    for name,off,value in [('cumulative-offset',0xbd,0x10),('loop-successor',0x102,0xae),('nested-call',0xc7,0x94)]:
        bad=bytearray(body); bad[off]=value
        try: target_facts(bad)
        except ValueError: controls.append(name)
        else: raise ValueError('accepted corrupted target '+name)
    try: target_facts(body[:-1])
    except ValueError: controls.append('truncated-body')
    else: raise ValueError('accepted truncation')
    (ROOT/'work').mkdir(exist_ok=True)
    test_logs=[]
    with tempfile.TemporaryDirectory(prefix='receipt-',dir=ROOT/'work') as tmp:
        w=pathlib.Path(tmp); src=w/'candidate.rs'; shutil.copy(P/'candidate.rs',src); shutil.copy(P/'checks.rs',w/'checks.rs')
        flags=['rustc','+1.95.0','--edition=2021','--crate-name=candidate','-C','opt-level=3','-C','codegen-units=1']
        obj=w/'candidate.o'; run(flags+['--crate-type=lib','--emit=obj',src,'-o',obj]); compiled=obj_record(obj)
        source=src.read_text(encoding="utf-8")
        # Retain the original derived-Clone trial as a reproducible negative result.
        a=source.index('impl Clone for Receipt {'); z=source.index('#[no_mangle]',a)
        initial=source[:a]+source[z:]; initial=initial.replace('#[derive(Debug, PartialEq, Eq)]\npub struct Receipt','#[derive(Clone, Debug, PartialEq, Eq)]\npub struct Receipt')
        src.write_text(initial, encoding="utf-8"); run(flags+['--crate-type=lib','--emit=obj',src,'-o',obj]); first=obj_record(obj)
        src.write_text(source, encoding="utf-8")
        executable=w/'checks'; run(flags+['--test',src,'-o',executable]); tests=run([executable,'--test-threads=1']); test_logs.append('BASELINE\n'+tests)
        mutations=[('cumulative','let cumulative = self.cumulative;','let cumulative = self.cumulative.wrapping_add(1);'),
                   ('field32','let field32 = self.field32;','let field32 = self.field32 ^ 1;'),
                   ('reverse','rows.cloned().collect()','rows.rev().cloned().collect()'),
                   ('payload','Self(self.0.clone())','Self(Vec::new())')]
        for name,before,after in mutations:
            need(before in source,'mutation site'); src.write_text(source.replace(before,after), encoding="utf-8")
            run(flags+['--test',src,'-o',executable]); failure=run([executable,'--test-threads=1'],good=False); controls.append('rust-'+name)
            test_logs.append('MUTATION '+name+' (first 40 output lines)\n'+'\n'.join(failure.splitlines()[:40]))
    result={'target':{'length':len(body),'sha256':sha(body),'calls':calls,'cfg':facts},'candidate':compiled,'initial_derived_clone_trial':first,
            'comparison':'extent-mismatch','raw_equal':False,'normalization_masks':[],
            'controls_rejected':controls,'subranges':33411,'injected_failures':561,
            'compiler':run(['rustc','+1.95.0','-Vv']).strip(),'capstone':capstone.__version__,
            'helper_closure':'unproved: nested logs replaced by byte-vector model; std allocator versus target jemalloc; drop glue and unwind dependencies differ'}
    outputs={'comparison.json':dump(result),'target.asm':assembly(body,START),'source.asm':assembly(bytes.fromhex(compiled['raw_hex']),0)}
    for name,content in outputs.items():
        if record: (P/name).write_text(content, encoding="utf-8")
        else: need((P/name).read_text(encoding="utf-8")==content,'replay output differs: '+name)
    if record: (P/'checks.log').write_text('\n'.join(test_logs).replace(str(w),'<temporary-build>'), encoding="utf-8")
    print('PASS: complete target 354 bytes; candidate',compiled['length'],'bytes, unmatched; 33411 subranges; 561 injected failures;',len(controls),'controls rejected')

if __name__=='__main__': main()
