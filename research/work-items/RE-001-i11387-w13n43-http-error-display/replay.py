#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Static dispatch verification; only independently compiled probes execute."""
import json, os, re, struct, subprocess, tempfile
from pathlib import Path
import capstone
from capstone.x86 import X86_OP_REG, X86_OP_IMM, X86_OP_MEM
from elf import Elf, check, sha
P=Path(__file__).resolve().parent
SHA='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
OBJ=0x100000000000; FMT=0x200000000000
class Image(Elf):
    def __init__(self,path,digest=None):
        super().__init__(path,digest)
        self.rel={}
        sec=self.elf.get_section_by_name('.rela.dyn')
        if sec:
            for r in sec.iter_relocations():
                if r['r_info_type']==8:self.rel[r['r_offset']]=r['r_addend']
    def word(self,a):return self.rel.get(a,struct.unpack('<Q',self.read(a,8))[0])
    def words(self,a,n):return [self.word(a+8*i) for i in range(n)]

def run(args):
    p=subprocess.run(args,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
    check(p.returncode==0,'command failed: '+str(args)+'\n'+p.stderr)
    return p.stdout.strip()

def decode(b,a):
    md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64);md.detail=True
    ins=list(md.disasm(b,a));check(sum(x.size for x in ins)==len(b),'undecoded instruction bytes')
    return ins

def execute_dispatch(e,body,addr,tag):
    """Tiny straight-line interpreter: reject any instruction outside this leaf ABI."""
    regs={'rdi':OBJ,'rsi':FMT}
    aliases={'eax':'rax','ecx':'rcx','edi':'rdi','esi':'rsi'}
    def get(n):return regs[aliases.get(n,n)]
    for ins in decode(body,addr):
        regs['rip']=ins.address+ins.size
        def location(op):
            m=op.mem
            return (get(ins.reg_name(m.base)) if m.base else 0)+(get(ins.reg_name(m.index))*m.scale if m.index else 0)+m.disp
        def read(op):
            if op.type==X86_OP_REG:return get(ins.reg_name(op.reg))
            if op.type==X86_OP_IMM:return op.imm
            check(op.type==X86_OP_MEM,'unsupported operand')
            a=location(op)
            if a==OBJ and op.size==1:return tag
            check(op.size==8,'unsupported memory access')
            return e.word(a)
        ops=ins.operands
        if ins.mnemonic in ('mov','movzx','lea'):
            check(ops[0].type==X86_OP_REG,'unexpected memory write')
            v=location(ops[1]) if ins.mnemonic=='lea' else read(ops[1])
            name=ins.reg_name(ops[0].reg);regs[aliases.get(name,name)]=v
        elif ins.mnemonic=='add':
            name=ins.reg_name(ops[0].reg);regs[name]=get(name)+read(ops[1])
        elif ins.mnemonic=='inc':
            name=ins.reg_name(ops[0].reg);regs[name]=get(name)+1
        elif ins.mnemonic=='jmp':
            check(ins.address+ins.size==addr+len(body),'tail jump is not terminal')
            return read(ops[0]),regs['rdi'],regs['rsi']
        else:raise ValueError('unsupported instruction '+ins.mnemonic)
    raise ValueError('missing terminal indirect call')

def reject(label,fn):
    try:fn()
    except (ValueError,KeyError,struct.error):print('REJECTED',label, flush=True);return
    raise AssertionError('accepted negative control '+label)

def validate(e,body,addr,table,expected_callbacks):
    for i,cb in enumerate(expected_callbacks):
        check(execute_dispatch(e,body,addr,i)==(cb,OBJ+1,FMT),'dispatch mismatch at tag '+str(i))

def candidate(e,expected_names):
    a,n=e.symbol('dispatch');b=e.read(a,n);table,_=e.symbol('DISPATCH_TABLE')
    sym=e.elf.get_section_by_name('.symtab');callbacks=[]
    for i,name in enumerate(expected_names):
        vt=e.word(table+8*i);words=e.words(vt,7)
        check(words[:3]==[0,1 if i in (2,3) else 0,1],'candidate layout differs')
        names=[s.name for s in sym.iter_symbols() if s['st_value']==words[4]]
        check(any(name in s and 'Display' in s for s in names),'candidate callback type/slot differs')
        callbacks.append(words[4])
    validate(e,b,a,table,callbacks)
    return a,b

def main():
    if (P/'MANIFEST.sha256').exists():
        for line in (P/'MANIFEST.sha256').read_text().splitlines():
            h,n=line.split('  ',1);check(sha((P/n).read_bytes())==h,'manifest mismatch '+n)
    r=json.loads((P/'target.json').read_text());focused=json.loads((P/'focused-inputs.json').read_text())
    check(not focused['overlaps'],'baseline target already covered')
    upstream=(P/'upstream-error.rs.txt').read_text()
    enum=upstream.split('enum ErrorKind {',1)[1].split('}',1)[0]
    source_names=re.findall(r'\w+\((?:\w+::)*(\w+)\)',enum)
    check(source_names==[row['name'] for row in r['entries']],'official enum order differs')
    check('fmt::Display::fmt(self.get_ref(), f)' in upstream,'official Display forwarding differs')
    check('self.get_ref().source()' in upstream,'official source forwarding differs')
    e=Image(os.environ.get('NODE115_ELF','artifacts/node/115/hl-node'),SHA)
    check(r['target_sha256']==SHA,'record target mismatch')
    a=r['start'];b=e.read(a,r['length']);f,pos,fb=e.fde(a)
    check(b.hex()==r['body_hex'],'raw body differs')
    check(f['initial_location']==a and f['address_range']==len(b)==23,'FDE extent mismatch')
    check(pos==r['fde_section_offset'] and fb.hex()==r['fde_hex'],'FDE bytes differ')
    print('target',SHA,'complete_FDE',hex(a),len(b),'body',b.hex(), flush=True)
    for ins in decode(b,a):print(hex(ins.address),ins.bytes.hex(),ins.mnemonic,ins.op_str, flush=True)
    for row,source in zip(r['entries'],focused['debug_ownership_records']):
        vt=e.word(r['table']+row['tag']*8);check(vt==row['vtable'],'table pointer differs')
        words=e.words(vt,11);check(words==row['words'],'vtable differs')
        check(words[:3]==[0,1 if row['tag'] in (2,3) else 0,1],'target layout differs')
        check(source['start']==words[3] and row['name'] in source['label'],'ownership record mismatch')
        check(row['debug_sha256']==source['target_body_sha256'],'compiled Debug evidence hash differs')
        for slot,key in [(3,'debug'),(4,'display')]:
            check(sha(e.read(words[slot],row[key+'_length']))==row[key+'_sha256'],'callback bytes differ')
        print('target_tag',row['tag'],row['name'],'vtable',hex(vt),'Display',hex(words[4]), flush=True)
    anchor=r['debug_anchor'];ab=e.read(anchor['address'],anchor['length'])
    check(sha(ab)==anchor['body_sha256'],'debug anchor differs')
    check(e.read(anchor['string_address'],11)==b'http::Error','wrong outer error identity')
    ins=[i for i in decode(ab,anchor['address']) if i.address==anchor['table_lea_address']][0]
    check(ins.mnemonic=='lea' and ins.address+ins.size+ins.operands[1].mem.disp==r['table'],'debug uses a different table')
    for ref in r['outer_refs']:check(e.word(ref)==a,'outer vtable reference differs')
    callbacks=[row['words'][4] for row in r['entries']]
    validate(e,b,a,r['table'],callbacks)
    print('PASS all seven target dispatch paths: selected Display, payload +1, unchanged formatter', flush=True)
    print('rustc',run(['rustc','--version']), flush=True);print('python',run(['python3','--version']), flush=True)
    print('binutils',run(['objdump','--version']).splitlines()[0], flush=True);print('capstone',capstone.__version__, flush=True)
    import elftools;print('pyelftools',elftools.__version__, flush=True)
    check('1.95.0' in run(['rustc','--version']),'requires rustc 1.95.0')
    names=[row['name'] for row in r['entries']]
    scratch=P/'.scratch';scratch.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='http-dispatch-',dir=scratch) as tmp:
        tmp=Path(tmp);src=(P/'probe.rs').read_text();flags=['rustc','--edition=2021','-O','-C','panic=abort']
        out=tmp/'probe';run(flags+[str(P/'probe.rs'),'-o',str(out)])
        ce=Image(out);ca,cb=candidate(ce,names)
        print('candidate_complete_symbol',len(cb),'body',cb.hex(),'raw_equal',cb==b, flush=True)
        for ins in decode(cb,ca):print('candidate',ins.bytes.hex(),ins.mnemonic,ins.op_str, flush=True)
        print('PASS static dispatch semantics; byte identity NOT established; no byte masks', flush=True)
        test=tmp/'tests';run(['rustc','--edition=2021','-O','--test',str(P/'probe.rs'),'-o',str(test)])
        print(run([str(test),'--test-threads=1']), flush=True)
        # Preserve the ordinary enum-to-trait source as a compiled negative byte comparison.
        natural=src.replace('''    // Target-specific rustc 1.95 layout, checked for all seven valid variants below.
    let p=e as *const Kind as *const u8;
    let inner: &dyn Error=unsafe {
        std::mem::transmute((p.add(1),DISPATCH_TABLE.get_unchecked(*p as usize).0))
    };
    fmt::Display::fmt(inner, f)''','''    fmt::Display::fmt(e.inner(), f)''')
        check(natural!=src,'natural-source substitution failed')
        ns=tmp/'natural.rs';ns.write_text(natural)
        for model in ('pic','static'):
            no=tmp/('natural-'+model+'.o')
            run(flags+['-C','relocation-model='+model,'--emit=obj',str(ns),'-o',str(no)])
            ne=Image(no);nb=ne.elf.get_section_by_name('.text.dispatch').data()
            print('natural_enum_model',model,'complete_section',len(nb),'raw',nb.hex(),'raw_equal',nb==b, flush=True)
            check(nb!=b,'expected recorded natural-model mismatch changed')
        alternatives={
            'Debug_slot':src.replace('fmt::Display::fmt(inner, f)','fmt::Debug::fmt(inner, f)'),
            'payload_plus_two':src.replace('(p.add(1),DISPATCH_TABLE','(p.add(2),DISPATCH_TABLE'),
            'swapped_status_method':src.replace('vtable(&InvalidStatusCode),vtable(&InvalidMethod)','vtable(&InvalidMethod),vtable(&InvalidStatusCode)'),
        }
        for label,text in alternatives.items():
            rs=tmp/(label+'.rs');rs.write_text(text);exe=tmp/label;run(flags+[str(rs),'-o',str(exe)])
            ae=Image(exe);aa,an=ae.symbol('dispatch')
            print('compiled_alternative',label,'length',an,'raw',ae.read(aa,an).hex(), flush=True)
            reject(label,lambda:candidate(ae,names))
        # The target-source default source slot is a direct discriminator against Error::source.
        bad=bytearray(b);bad[20]=0x30
        reject('target_wrong_vtable_slot',lambda:validate(e,bad,a,r['table'],callbacks))
        bad=bytearray(b);bad[16]=0xc6
        reject('target_increment_wrong_argument',lambda:validate(e,bad,a,r['table'],callbacks))
        reject('truncated_body',lambda:validate(e,b[:-1],a,r['table'],callbacks))
        class WrongTable:
            def word(self,addr):return e.word(addr+8) if addr==r['table'] else e.word(addr)
        reject('corrupt_table_entry',lambda:validate(WrongTable(),b,a,r['table'],callbacks))
        reject('wrong_digest',lambda:Image(os.environ.get('NODE115_ELF','artifacts/node/115/hl-node'),'0'*64))
        reject('wrong_FDE_extent',lambda:check(f['address_range']==22,'extent mismatch'))
    print('PASS ownership/dispatch replay; callbacks modeled, target never executed; version unresolved', flush=True)
if __name__=='__main__':main()
