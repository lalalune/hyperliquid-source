"""Static comparison of the initialized RandomState path. Run from repo root."""
from pathlib import Path
from hashlib import sha256
import json
import subprocess
import sys
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_OP_REG, X86_OP_IMM, X86_REG_FS
from elftools.elf.elffile import ELFFile

p = Path(__file__).parent.relative_to(Path.cwd())
tmp = Path('work/mdex')
tmp.mkdir(exist_ok=True)
digest = lambda data: sha256(data).hexdigest()
elf = Path('artifacts/node/115/hl-node')
assert digest(elf.read_bytes()) == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
node = ELFFile(elf.open('rb'))
start, end = 0x38cca40, 0x38ccc1d

def read(va, n):
    node.stream.seek(next(node.address_offsets(va, n)))
    data = node.stream.read(n)
    assert len(data) == n
    return data

target = read(start, end-start)
for line in open('work/index/node-115-fde.tsv'):
    if line.startswith(('0x38cca40\t', '0x3f10940\t')):
        print(line.strip())
        a,b = [int(x,16) for x in line.split()[:2]]
        assert b == {start:end,0x3f10940:0x3f109b2}[a]
        if a == start:
            constructor = b
        else:
            caller = b
assert constructor == end and caller == 0x3f109b2
cs = Cs(CS_ARCH_X86,CS_MODE_64)
cs.detail = True
call = next(cs.disasm(read(0x3f10952,5),0x3f10952))
assert call.mnemonic == 'call' and call.operands[0].imm == start
assert next(cs.disasm(read(0x3f1097a,5),0)).op_str == 'edx, 0x120'
base = 0x646f048
rel = next(r for r in node.get_section_by_name('.rela.dyn').iter_relocations()
           if r['r_offset'] == base)
assert rel['r_info_type'] == 8 and read(rel['r_addend'],16) == b'\xff'*16
assert read(base+8,24) == bytes(24)

def build(name, source):
    obj = tmp / (name+'.o')
    subprocess.run(['rustc','+1.95.0','--edition','2021','-O','--emit=obj',
                    str(source),'-o',str(obj)],check=True)
    f = ELFFile(obj.open('rb'))
    sym, = f.get_section_by_name('.symtab').get_symbol_by_name('book')
    body = f.get_section(sym['st_shndx']).data()
    assert sym['st_info']['type']=='STT_FUNC' and sym['st_size']==len(body)
    refs = {}
    for r in f.get_section_by_name('.rela.text.book').iter_relocations():
        s = f.get_section_by_name('.symtab').get_symbol(r['r_info_sym'])
        if r['r_info_type']==2:
            tab = f.get_section(s['st_shndx'])
            assert tab.data()==bytes(32)
            ptr, = f.get_section_by_name('.rela'+tab.name).iter_relocations()
            dest = f.get_section_by_name('.symtab').get_symbol(ptr['r_info_sym'])
            assert ptr['r_offset']==ptr['r_addend']==0 and ptr['r_info_type']==1
            assert f.get_section(dest['st_shndx']).data()[:16]==b'\xff'*16
            refs[r['r_offset']] = r['r_addend']+4
        elif r['r_info_type']==22:
            assert 'RandomState' in s.name
            refs[r['r_offset']] = 'tls'
    return body,refs

def trace(body, va, refs):
    # Tuples of abstract 64-bit lanes. Walk fallthrough only, TLS flag = 1.
    regs = {'rdi':('out',),'rsi':('arg1',),'rdx':('arg2',),'rsp':('stack',)}
    mem = {('tls',0):'lo', ('tls',8):'hi', ('table',0):'empty'}
    mem.update({('table',i):0 for i in (8,16,24)})
    ins = list(cs.disasm(body,va))
    assert sum(i.size for i in ins)==len(body)
    for i in ins:
        op = i.operands
        m = i.mnemonic
        def addr(o):
            b = i.reg_name(o.mem.base)
            assert not o.mem.index
            if b=='rip':
                return 'table', (i.address+i.size+o.mem.disp-base if va
                                 else refs[i.address+i.disp_offset])
            if o.mem.segment==X86_REG_FS:
                assert regs[b] in [(-1104,),('tls',)]
                return 'tls',o.mem.disp
            return regs[b][0],o.mem.disp
        def val(o):
            if o.type==X86_OP_REG:
                return regs[i.reg_name(o.reg)]
            if o.type==X86_OP_IMM:
                return (o.imm,)
            if not va and refs.get(i.address+i.disp_offset)=='tls':
                return ('tls',)
            k,d = addr(o)
            return tuple(mem[k,d+j] for j in range(0,o.size,8))
        if m in ('push','pop','sub','add'):
            assert m in ('push','pop') or i.op_str=='rsp, 0x78'
        elif m=='cmp':
            assert addr(op[0])==('tls',16)
            flag = op[1].imm
        elif m in ('je','jne'):
            assert (flag,m) in [(0,'je'),(1,'jne')]
        elif m=='xorps':
            assert op[0].reg==op[1].reg
            regs[i.reg_name(op[0].reg)]=(0,0)
        elif m=='lea':
            assert addr(op[1])==('lo',1)
            regs[i.reg_name(op[0].reg)]=('lo+1',)
        elif m=='inc':
            assert addr(op[0])==('tls',0)
            mem['tls',0]='lo+1'
        elif m in ('mov','movups'):
            v=val(op[1])
            assert len(v)*8==op[0].size
            if op[0].type==X86_OP_REG:
                regs[i.reg_name(op[0].reg)]=v
            else:
                k,d=addr(op[0])
                for j,x in enumerate(v):
                    mem[k,d+8*j]=x
        elif m=='ret':
            assert regs['rax']==('out',)
            assert sorted(d for k,d in mem if k=='out')==list(range(0,288,8))
            return [mem['out',d] for d in range(0,288,8)]+[mem['tls',0],mem['tls',8]]
        else:
            raise ValueError(i.op_str)
    raise ValueError('missing ret')

body,refs=build('book',p/'book.rs')
for name,b in [('target',target),('source',body)]:
    print(name,len(b),digest(b),b.hex())
expected=trace(target,start,{})
actual=trace(body,0,refs)
print('target lanes, then TLS',expected)
print('source lanes, then TLS',actual)
assert actual==expected
bad=tmp/'swapped.rs'
bad.write_text((p/'book.rs').read_text(encoding="utf-8").replace('        b,\n        a,','        a,\n        b,'), encoding="utf-8")
other,rr=build('swapped',bad)
def differences(v):
    return [i for i,x in enumerate(v) if x!=expected[i]]
swap=differences(trace(other,0,rr))
assert swap==[33,34]
print('swapped Rust inputs rejected at lanes',swap)
inc=0x38ccb69-start
# Offline omission control on decoded path, never executed.
missing=differences(trace(target[:inc]+target[inc+5:],start,{}))
assert missing==[36]
print('omitted TLS increment rejected at lane',missing)
row=dict(id='node115-dex-book-new-38cca40',component='dex-registry',target='node115',
         label='PerpDex push_book entry constructor (layout projection)',
         start=start,end=end,target_body_sha256=digest(target),
         source_kind='Rust 1.95.0 optimized object',boundary_basis='Complete #115 FDE and book STT_FUNC',
         source=dict(path=str(p/'book.bin'),encoding='binary',offset=0,length=len(body),body_sha256=digest(body)),
         evidence=str(p/'offline.log'),comparison_mode='extent-mismatch')
for fn,data in [('book.bin',body),('candidate.json',(json.dumps(dict(schema_version=1,windows=[row]),indent=2)+'\n').encode())]:
    if '--save' in sys.argv:
        (p/fn).write_bytes(data)
    assert (p/fn).read_bytes()==data
