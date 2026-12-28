#!/usr/bin/env python3
"""Static target checks and independent Rust execution only. No required arguments."""
import hashlib, io, json, os, subprocess, sys, tempfile
from pathlib import Path
import capstone
from elftools.elf.elffile import ELFFile
P = Path(__file__).resolve().parent
ROOT = P.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from fde_extents import eh_frame_records
RECORD = sys.argv[1:] == ['--record']
assert not sys.argv[1:] or RECORD
if not RECORD and (P/'MANIFEST.sha256').exists():
    for line in (P/'MANIFEST.sha256').read_text(encoding="utf-8").splitlines():
        digest, name = line.split('  ', 1)
        assert hashlib.sha256((P/name).read_bytes()).hexdigest() == digest, name
DIGEST = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
sha = lambda b: hashlib.sha256(b).hexdigest()
binary = (ROOT/'artifacts/node/115/hl-node').read_bytes()
assert sha(binary) == DIGEST
elf = ELFFile(io.BytesIO(binary))
def at(va, size):
    for s in elf.iter_segments():
        if s['p_type']=='PT_LOAD' and s['p_vaddr'] <= va and va+size <= s['p_vaddr']+s['p_filesz']:
            off = s['p_offset']+va-s['p_vaddr']; return binary[off:off+size]
    raise AssertionError(hex(va))
cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
cs.detail = True
_, fdes = eh_frame_records(binary)
starts = [0x22bdb00,0x26994a0,0x26c8910,0x1cf4750]
fs = {s:next(f for f in fdes if f['start']==s) for s in starts}
assert fs[0x22bdb00]['end']==0x22bdf99
assert fs[0x1cf4750]['end']==0x1cf4e01
ins = {}
for s,f in fs.items():
    seq = list(cs.disasm(at(s,f['end']-s),s))
    assert sum(i.size for i in seq)==f['end']-s
    bounds={i.address for i in seq}
    for i in seq:
        if i.group(capstone.CS_GRP_JUMP) and i.operands[0].type==capstone.CS_OP_IMM:
            assert i.operands[0].imm in bounds
        ins[i.address]=i
# Semantics-sensitive anchors, independent of full-body hash verification below.
anchors = {
0x22bdb14:('mov','rax, qword ptr [rsi + 0x40]'),
0x22bdb95:('lea','rcx, [rax + 0x14]'),
0x22bdbad:('call','0x2387b20'),
0x22bdbbb:('mov','ecx, dword ptr [rax + 0x10]'),
0x22bdbc2:('movups','xmm0, xmmword ptr [rax]'),
0x22bdc24:('cmp','rcx, 5'),
0x22bdc28:('mov','r15d, 4'),
0x22bdc32:('mov','ecx, 0x14'),
0x22bdd42:('add','rbp, 0x14'),
0x22bdd83:('lea','rcx, [rax + 0x14]'),
0x22bdda3:('call','0x2387b20'),
0x22bde59:('cmp','r14, 1'),
0x22bde63:('mov','edi, 0xe8'),
0x22bdec9:('call','0x1cf4750'),
0x22bdef4:('mov','qword ptr [rbx], 0'),
0x22bdefb:('mov','qword ptr [rbx + 0x10], 0'),
0x22bdf18:('cmp','r14, 0x15'),
0x22bdf23:('mov','edx, 1'),
0x22bdf2e:('call','0x26c8910'),
0x26c898a:('mov','edx, 0x14'),
0x26c8996:('jns','0x26c8979'),
0x1cf492b:('mov','esi, dword ptr [rcx + 0x10]'),
0x1cf4932:('movups','xmm0, xmmword ptr [rcx]'),
0x1cf493f:('movd','xmm1, dword ptr [rsp + 0x10]'),
0x1cf4945:('movd','xmm2, dword ptr [rsp + 0x51]'),
0x1cf494b:('pcmpeqb','xmm2, xmm1'),
0x1cf494f:('pcmpeqb','xmm0, xmmword ptr [rsp]'),
0x1cf495f:('cmp','edi, 0xffff'),
0x1cf4965:('jne','0x1cf49f7'),
0x1cf49b4:('cmp','edx, 0xffff'),
0x1cf49f7:('mov','byte ptr [rsp + 0x40], sil'),
0x1cf4a17:('cmp','rax, 0xb'),
0x1cf4895:('inc','qword ptr [r13]'),
0x1cf4873:('mov','word ptr [r15 + 0xe6], cx'),
0x1cf4883:('mov','dword ptr [r15 + rax*4 + 0x18], ecx'),
0x1cf488e:('movdqu','xmmword ptr [r15 + rax*4 + 8], xmm0'),
0x1cf4c7c:('shl','rax, 2'),
0x1cf4c80:('lea','rsi, [rax + rax*4]'),
}
def check_anchor(va, code):
    seq=list(cs.disasm(code,va)); assert seq
    assert (seq[0].mnemonic,seq[0].op_str)==anchors[va], (hex(va), seq[0].mnemonic,seq[0].op_str)
for va in anchors: check_anchor(va,bytes(ins[va].bytes))
mutations=[]
for va in [0x22bdb95,0x22bdc28,0x22bdc32,0x22bdd42,0x22bde59,0x22bdf18,0x26c898a,0x1cf495f,0x1cf49b4,0x1cf4a17]:
    data=bytearray(ins[va].bytes); data[-1]^=1
    try: check_anchor(va,bytes(data))
    except AssertionError: mutations.append(hex(va))
    else: raise AssertionError('accepted operand corruption')
# Actual dynamic relocation ownership, not a guessed GOT slot value.
relas=list(elf.get_section_by_name('.rela.dyn').iter_relocations())
def relocation(slot):
    rs=[r for r in relas if r['r_offset']==slot]; assert len(rs)==1
    r=rs[0]; return {'slot':hex(slot),'type':r['r_info_type'],'addend':hex(r['r_addend'])}
rels=[relocation(s) for s in [0x64e4e08,0x64df480,0x64df4a0]]
assert rels[0]['type']==8 and rels[0]['addend']=='0x36e2eb0'
assert rels[1]['type']==8 and rels[1]['addend']=='0x6355830'
# Revalidate the pre-existing whole dependency body without awarding new credit.
linked=(ROOT/'research/work-items/RE-002-node115-btree-bulk-link/linked-code.bin').read_bytes()[9247:9247+1713]
assert linked==at(0x1cf4750,1713)
assert sha(linked)=='5f12ed56dd6b8bea8f2884aeecd11abf34e57d92c1935e3b9caaa7d12360c8ab'
collector=[i for a,i in ins.items() if 0x22bdb00<=a<0x22bdf99]
selector_calls=[hex(i.address) for a,i in ins.items() if 0x26994a0<=a<fs[0x26994a0]['end'] and i.mnemonic=='call' and i.op_str=='0x22bdb00']
assert len(selector_calls)==1
# Prior packet was absent from the synced tree; its preserved target digest still agrees.
assert sha(at(0x26994a0,683))=='c5aadd60b6c7157c71298023ebdf1f583ea84c18138bf65551012bb7730ce6ed'
observations={'target':DIGEST,'fdes':list(fs.values()),'selector_calls':selector_calls,
 'collector_branches':[{'va':hex(i.address),'operation':i.mnemonic,'target':i.op_str} for i in collector if i.group(capstone.CS_GRP_JUMP)],
 'collector_instructions':len(collector),'collector_body_sha256':sha(at(0x22bdb00,1177)),
 'calls':[{'va':hex(i.address),'operand':i.op_str,'bytes':i.bytes.hex()} for i in collector if i.mnemonic=='call'],
 'anchors':{hex(a):{'instruction':' '.join(v),'bytes':ins[a].bytes.hex()} for a,v in anchors.items()},
 'relocations':rels,'operand_corruptions_rejected':mutations,
 'dependency_body_revalidated':{'start':'0x1cf4750','bytes':1713,'sha256':sha(linked)}}
def savecheck(name,value):
    text=json.dumps(value,indent=2,sort_keys=True)+'\n'
    if RECORD: (P/name).write_text(text, encoding="utf-8")
    else: assert (P/name).read_text(encoding="utf-8")==text, name
savecheck('observations.json',observations)
if RECORD:
    chosen=collector+[ins[a] for a in sorted(anchors) if not 0x22bdb00<=a<0x22bdf99]
    (P/'raw.txt').write_text('\n'.join(f'{i.address:08x}  {i.bytes.hex():30} {i.mnemonic} {i.op_str}' for i in chosen)+'\n', encoding="utf-8")
    (P/'raw.txt').write_text('\n'.join(line.rstrip() for line in (P/'raw.txt').read_text(encoding="utf-8").splitlines())+'\n', encoding="utf-8")
work=ROOT/'work/worker41-key-collector'; work.mkdir(parents=True,exist_ok=True)
def run(args, expected=0):
    r=subprocess.run(args,text=True,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=90)
    assert r.returncode==expected,(args,r.returncode,r.stdout)
    return r.stdout
version=run(['rustc','--version']).strip(); assert version.startswith('rustc 1.95.0 ')
with tempfile.TemporaryDirectory(dir=work) as tmp:
    t=Path(tmp); objects=[]
    for variant in ['a','b']:
        d=t/variant; d.mkdir(); source=d/'model.rs'; source.write_bytes((P/'model.rs').read_bytes())
        obj=d/'model.o'
        run(['rustc','--edition=2024','--crate-name','key_collector','--crate-type','lib','-C','opt-level=3','--emit=obj','--remap-path-prefix',str(d)+'=/evidence',str(source),'-o',str(obj)])
        objects.append(obj.read_bytes())
    assert objects[0]==objects[1]
    oe=ELFFile(io.BytesIO(objects[0])); sym=next(s for s in oe.get_section_by_name('.symtab').iter_symbols() if s.name=='collect_keys')
    body=oe.get_section(sym['st_shndx']).data()[sym['st_value']:sym['st_value']+sym['st_size']]
    reloc=[]
    for sec in oe.iter_sections():
        if sec['sh_type']=='SHT_RELA' and sec['sh_info']==sym['st_shndx']:
            table=oe.get_section(sec['sh_link'])
            for r in sec.iter_relocations():
                reloc.append({'offset':r['r_offset'],'type':r['r_info_type'],'addend':r['r_addend'],'symbol':table.get_symbol(r['r_info_sym']).name})
    comparison={'rustc':version,'two_objects_identical':True,'object_sha256':sha(objects[0]),'source_length':len(body),'source_sha256':sha(body),'target_length':1177,'target_sha256':sha(at(0x22bdb00,1177)),'comparison':'extent-mismatch' if len(body)!=1177 else 'equal-extent-unmatched','masks':[],'relocations':reloc}
    savecheck('comparison.json',comparison)
    if RECORD:
        (P/'source-disassembly.txt').write_text(run(['objdump','-dr','-Mintel','--disassemble=collect_keys',str(t/'a/model.o')]).replace(str(t/'a/model.o'),'model.o'), encoding="utf-8")
        (P/'source-disassembly.txt').write_text('\n'.join(line.rstrip() for line in (P/'source-disassembly.txt').read_text(encoding="utf-8").splitlines())+'\n', encoding="utf-8")
    test=t/'test'
    run(['rustc','--edition=2024','--test',str(P/'model.rs'),'-o',str(test)])
    print(run([str(test),'--test-threads=1']).strip())
    text=(P/'model.rs').read_text(encoding="utf-8")
    mutants={
      'missing-second-span':('self.words.swap(1, 3);','return None; // self.words.swap(1, 3);'),
      'truncate-last-byte':('Some(unsafe { p.read_unaligned() })','Some({ let mut k = unsafe { p.read_unaligned() }; k[19] = 0; k })'),
      'erase-first-byte':('Some(unsafe { p.read_unaligned() })','Some({ let mut k = unsafe { p.read_unaligned() }; k[0] = 0; k })'),
      'skip-singleton':('out.write(copy.collect());','out.write(if copy.size_hint().0 == 1 { BTreeSet::new() } else { copy.collect() });'),
    }
    for name,(old,new) in mutants.items():
        assert text.count(old)==1
        source=t/(name+'.rs'); source.write_text(text.replace(old,new), encoding="utf-8"); exe=t/name
        run(['rustc','--edition=2024','--test',str(source),'-o',str(exe)])
        log=run([str(exe),'--test-threads=1'],101)
        assert 'assertion `left == right` failed' in log
    print('Rust assertion mutants rejected:', ', '.join(mutants))
print('Static anchors:',len(anchors),'operand corruptions rejected:',len(mutations))
print('Full source/target extents:',comparison['source_length'],'/',comparison['target_length'],'; no masks or identity credit')
print('Existing dependency body revalidated: 1713 bytes; no new dependency credit')
print('PASS: static target inspection and independent Rust tests; captured target never executed')
