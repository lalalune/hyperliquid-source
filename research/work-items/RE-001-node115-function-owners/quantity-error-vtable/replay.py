"""Static Rust Debug vtable, optional quantity writer and panic edge. Run at repo root."""
import io
import runpy
import struct
import subprocess
import tempfile
from pathlib import Path

from elftools.elf.elffile import ELFFile

here = Path(__file__).resolve().parent
prior = runpy.run_path(str(here.parent/'header-optional-quantities/replay.py'))
a, check = prior['a'], prior['check']
debug, vt, literal = 0x294a510, 0x6443eb8, 0x601623
probe = b"""fn main() {
    std::hint::black_box(&std::fmt::Error as &dyn std::fmt::Debug);
}
"""
print(subprocess.check_output(['rustc','-Vv'],text=True).strip())
print(probe.decode().strip())


def build(link):
    with tempfile.TemporaryDirectory(dir='work') as tmp:
        mode = '--emit=obj=q.o,link=q' if link else '--emit=obj=q.o'
        cmd = ['rustc','-O','-C','lto=fat',mode,'-']
        print(' '.join(cmd))
        subprocess.run(cmd,input=probe,cwd=tmp,check=True)
        obj = ELFFile(io.BytesIO((Path(tmp)/'q.o').read_bytes()))
    sym, = [s for s in obj.get_section_by_name('.symtab').iter_symbols()
            if s['st_info']['type']=='STT_FUNC' and s.name.endswith('4core3fmtNtB5_5ErrorNtB5_5Debug3fmt')]
    sec = obj.get_section(sym['st_shndx'])
    code = sec.data()
    if not (sym['st_value']==0 and len(code)==sym['st_size']):
        raise AssertionError()
    print(sym.name,a.sha(code),code.hex())
    rels = list(a.relocations(obj,sec))
    print('operands',[(k,t,b) for k,t,b,_ in rels])
    if not link:
        if not (len(code)==21 and len(rels)==2):
            raise AssertionError()
        print('extent mismatch 21 vs 25')
        return
    (k,t,b,s), = rels
    if not ((k,t,b)==(14,2,-4) and code[k:k+4]==bytes(4)):
        raise AssertionError()
    key = obj.get_section(s['st_shndx']).data()[s['st_value']:s['st_value']+5]
    if not (key==b'Error'):
        raise AssertionError()
    entry, = [x for x in obj.iter_sections() if x.name.startswith('.text._ZN8rust_out4main17h')]
    (site,mode,addend,target), = a.relocations(obj,entry)
    if not ((mode,addend)==(2,-4)):
        raise AssertionError()
    print('probe main PC32',site,'-> Debug table')
    tables = []
    for tab in obj.iter_sections():
        if tab.name.startswith('.data.rel.ro.') and tab.data_size==32 and obj.get_section_by_name('.rela'+tab.name):
            for pos,kind,add,s in a.relocations(obj,tab):
                if s['st_shndx']==sym['st_shndx']:
                    if not ((pos,kind,add,s['st_value'])==(24,1,0,0)):
                        raise AssertionError()
                    if not (len(list(a.relocations(obj,tab)))==1):
                        raise AssertionError()
                    if not (obj.get_section(target['st_shndx']).name==tab.name):
                        raise AssertionError()
                    tables.append(tab.data())
    table, = tables
    if not (table==struct.pack('<4Q',0,0,1,0)):
        raise AssertionError()
    print('vtable',table.hex(),'ABS64 +24',key.hex())
    return code,table,key


build(False)
code,table,key = build(True)
if not (build(True)==(code,table,key)):
    raise AssertionError()


def data(v,n):
    seg, = [s for s in a.elf.iter_segments() if s['p_type']=='PT_LOAD'
            and s['p_vaddr']<=v and v+n<=s['p_vaddr']+s['p_filesz']]
    off = v-seg['p_vaddr']+seg['p_offset']
    raw = a.image[off:off+n]
    print('data',hex(v),hex(off),raw.hex())
    return raw


def compare(v,raw,out,target):
    if not (out==target and len(raw)==len(out)):
        raise AssertionError()
    for j in range(len(out)):
        bad = bytearray(out)
        bad[j] ^= 1
        if not (bad!=target):
            raise AssertionError()
    print('placed',hex(v),sum(x==y for x,y in zip(raw,target)),len(out),a.sha(target))


def dis(v,n):
    ins = a.body(v,n)
    a.trace(ins)
    return {i.address:i for i in ins}


ix = dis(debug,25)
if not (a.ref(ix[debug+11])==literal):
    raise AssertionError()
check(ix,debug+18,'mov','edx, 5')
check(ix,debug+23,'jmp','rax')
placed = bytearray(code)
struct.pack_into('<i',placed,14,literal-debug-18)
compare(debug,code,placed,data(debug,25))
compare(literal,key,key,data(literal,5))
if not (data(0x7d9d2f,5)==key):
    raise AssertionError()
if not (struct.pack('<i',0x7d9d2f-debug-18)!=placed[14:18]):
    raise AssertionError()
print('same Error bytes at twin destination rejected by PC32')

got = {0x64df6f0:0x1680500,0x64df480:0x6355830,0x64df4a0:0x635de30,
       0x64df498:0x141e264,0x64df6a0:0x1680c30,0x64dfa00:0x167e9d0}
bindings = {**got,vt+24:debug,0x6444200:0x433a33,0x644a738:0x2b41530,
            0x644a740:0x2b412d0,0x644a748:0x2a91720}
found = []
for r in a.elf.get_section_by_name('.rela.dyn').iter_relocations():
    p = r['r_offset']
    if p in got or vt<=p<vt+32 or 0x6444200<=p<0x6444218 or 0x644a720<=p<0x644a750:
        if not ((r['r_info_type'],r['r_info_sym'])==(8,0)):
            raise AssertionError()
        found.append((p,r['r_addend']))
        print('RELATIVE',hex(p),hex(r['r_addend']))
if not (sorted(found)==sorted(bindings.items())):
    raise AssertionError()
for dest in set(bindings.values())-{debug,0x433a33}:
    a.body(dest)
disk = data(vt,32)
compare(vt,table,table,disk)
resolved = dict(found)
if not (table[:24]+struct.pack('<Q',debug)==disk[:24]+struct.pack('<Q',resolved[vt+24])):
    raise AssertionError()
if not (resolved[vt+24]!=0x4592ab0):
    raise AssertionError()
print('vtable 32/32 raw, method +24 resolved at image base zero')
if not (data(0x644a720,24)==struct.pack('<3Q',0,72,8)):
    raise AssertionError()
if not (data(0x6444200,24)==struct.pack('<QQII',0,64,48,10)):
    raise AssertionError()
path = a.image[resolved[0x6444200]:resolved[0x6444200]+64]
if not (path.endswith(b'z_vendor/ruint/src/support/serde.rs')):
    raise AssertionError()
print('location',a.sha(path),'ruint/src/support/serde.rs:48:10')
if not (data(0x6020c3,43)==b'called `Result::unwrap()` on an `Err` value'):
    raise AssertionError()
if not (data(0x6021e2,6)==bytes.fromhex('c12000806000')):
    raise AssertionError()
fmt = dis(0x29fcce0,100)
if not (data(a.ref(fmt[0x29fccea]),16)==b'0123456789abcdef'):
    raise AssertionError()
if not (data(a.ref(fmt[0x29fcd25]),2)==b'0x'):
    raise AssertionError()
pad = fmt[0x29fcd39]
if not (pad.address+pad.size+pad.disp==0x64dfa00):
    raise AssertionError()
plt = data(0x63f0a50,6)
if not (plt[:2]==b'\xff\x25' and 0x63f0a56+struct.unpack_from('<i',plt,2)[0]==0x64ee178):
    raise AssertionError()
rel = a.elf.get_section_by_name('.rela.plt')
jump, = [r for r in rel.iter_relocations() if r['r_offset']==0x64ee178]
if not (jump['r_info_type']==7 and a.elf.get_section(rel['sh_link']).get_symbol(jump['r_info_sym']).name=='_Unwind_Resume'):
    raise AssertionError()
print('JUMP_SLOT _Unwind_Resume')

v = 0x29fe9c0
ins = dis(v,328)
r = prior['records'][v]
off = r['source_offset']
raw = prior['blob'][off:off+328]
if not (r['end']==v+328 and a.sha(raw)==r['source_body_sha256']):
    raise AssertionError()
print(r['symbol'],off,r['build'],a.sha(raw),raw.hex())
out = bytearray(raw)
plan = [0x29fcce0,0x644a720,0x6021e2,0x64df6f0,0x25e8750,0x64df480,
        0x25e8220,0x64df4a0,0x64df498,0x6020c3,vt,0x6444200,0x64df6a0,0x64df4a0,0x63f0a50]
for field,dest in zip(r['relocations'],plan,strict=True):
    k = field['offset']
    i, = [i for i in ins.values() if i.address+i.size==v+k+4]
    if 'rip' in i.op_str:
        kind = 9 if dest in got else 2
        if not (i.mnemonic==('call' if kind==9 else 'lea')):
            raise AssertionError()
        if not (i.address+i.disp_offset==v+k and v+k+4+i.disp==dest):
            raise AssertionError()
    else:
        kind = 4
        if not (i.mnemonic=='call' and i.op_str==hex(dest) and i.address+i.imm_offset==v+k):
            raise AssertionError()
        if dest!=0x63f0a50:
            a.body(dest)
    if not ((field['kind'],field['width'],field['addend'])==(kind,4,-4)):
        raise AssertionError()
    if not (raw[k:k+4]==bytes(4)):
        raise AssertionError()
    struct.pack_into('<i',out,k,dest-v-k-4)
    print('bind',hex(i.address),kind,hex(dest))
compare(v,raw,out,data(v,328))
check(ins,0x29fea11,'jne','0x29feac8')
if not (ins[0x29feacf].op_str.startswith('rcx, [rip')):
    raise AssertionError()
check(ins,0x29fea55,'bswap','r12')
check(ins,0x29fea5b,'mov','edx, 8')
for field,dest in zip(r['relocations'],plan,strict=True):
    bad = out.copy()
    k = field['offset']
    struct.pack_into('<i',bad,k,dest+1-v-k-4)
    if not (bad!=a.image[v-4096:v-4096+328]):
        raise AssertionError()
print('390 byte mutations and 15 shifted writer bindings rejected, alternate Debug method rejected')
