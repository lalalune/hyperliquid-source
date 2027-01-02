"""Compare the BTree promotion and its large-sort dependency."""
from pathlib import Path
from hashlib import sha256
import struct
import subprocess
import sys
import tempfile

here = Path(__file__).resolve().parent
sys.path.insert(0,str(here.parent/'duration-collector'))
from compare import lines, verify_calls, decode, validate, show

assert __debug__
tree, sort = 0x387e760, 0x36f0d60
alloc = ('malloc',0x64df480)
release = ('sdallocx',0x64df4a0)
error = ('handle_error',0x64df498)
resume = ('_Unwind_Resume',0x63f0a50)
cmd = ['rustc','--edition=2021','--crate-type=cdylib','-O','-Clto=thin',
       '-Ccodegen-units=16','--emit=obj,llvm-ir']


def extract(obj, sym, section):
    row, = [l.split() for l in lines('nm','-S',obj) if l.endswith(' '+sym)]
    start,n = (int(v,16) for v in row[:2])
    hdr, = [l.split() for l in lines('objdump','-h',obj) if l.split()[1:2]==[section]]
    assert start+n<=int(hdr[2],16)
    off = int(hdr[5],16)+start
    refs = []
    for l in lines('objdump','-r','-j',section,obj):
        if 'R_X86_64_' in l:
            pos,kind,expr = l.split()
            p = int(pos,16)-start
            if 0<=p<n:
                assert p+4<=n and expr.endswith('-0x0000000000000004')
                refs.append((p,kind,expr.split('-')[0]))
    return obj.read_bytes()[off:off+n],refs


def build():
    with tempfile.TemporaryDirectory(dir='work') as folder:
        subprocess.run([*cmd,'--out-dir',folder,str(here/'map.rs')],check=True)
        root = Path(folder)
        defs = [(o,l.split()[-1]) for o in sorted(root.glob('*.o')) for l in lines('nm','-S',o) if ' T ' in l]
        (obj,name), = [(o,s) for o,s in defs if 'BTreeMap' in s and '9from_iter17' in s]
        assert sum(s==name for _,s in defs)==1
        (sort_obj,sym), = [(o,s) for o,s in defs if 'driftsort_main17' in s]
        base = extract(obj,name,'.text.'+name)
        drift = extract(sort_obj,sym,'.text.'+sym)
        ir = obj.with_suffix('.ll').read_bytes()
        decl = b'declare hidden void @'+sym.encode()+b'('
        assert ir.count(decl)==1
        exported = ir.replace(decl,decl.replace(b'hidden ',b''))
        assert exported.replace(decl.replace(b'hidden ',b''),decl)==ir
        results = []
        for mode,body in [('hidden',ir),('default',exported)]:
            src = root/(mode+'.ll')
            out = root/(mode+'.o')
            src.write_bytes(body)
            subprocess.run([sys.executable,here/'backend.py',src,out],check=True)
            results.append(extract(out,name,'.text'))
        control,visible = results
        assert control[0]==base[0]
        assert [(p,k.removesuffix('X'),s) for p,k,s in control[1]]==base[1]
        assert base[1][6]==(0x16b,'R_X86_64_PLT32',sym)
        assert visible[1][6]==(0x16c,'R_X86_64_GOTPCRELX',sym)
        return name,sym,base,visible,drift


def compare(addr,record,bindings):
    b,refs = record
    ins = decode(addr)
    show(ins)
    target = b''.join(i.bytes for i in ins)
    print('raw',len(b),sha256(b).hexdigest(),b.hex())
    print('target',target.hex())
    assert len(b)==len(target) and len(refs)==len(bindings)
    placed = bytearray(b)
    for (p,kind,sym),(token,dest) in zip(refs,bindings):
        assert token in sym and b[p:p+4]==bytes(4)
        if dest>=0x64df000:
            assert kind in ('R_X86_64_GOTPCRELX','R_X86_64_GOTPCREL') and b[p-2:p]==b'\xff\x15'
        else:
            assert kind=='R_X86_64_PLT32' and b[p-1]==0xe8
        print(hex(p),kind,sym,'-4',hex(dest))
        struct.pack_into('<i',placed,p,dest-4-addr-p)
    print('placed',placed.hex())
    assert placed==target and b!=target and placed[:-1]!=target
    for j in range(len(b)):
        bad = placed.copy()
        bad[j] ^= 1
        assert bad!=target
    print('PASS',hex(addr),len(b),'raw differences',sum(x!=y for x,y in zip(b,target)),
          'relocations',len(refs),'placed differences 0','flips rejected',len(b),'truncations rejected 1')


for tool in ('rustc','objdump','readelf'):
    print(lines(tool,'--version')[0])
for src in [here/'map.rs',here.parent/'duration-collector/collector.rs',here/'backend.py']:
    print(src.name,sha256(src.read_bytes()).hexdigest())
print(*cmd)
caller = decode(0x3cc83c0)
validate(caller,tree,[0x19f])
show([i for i in caller if 0x3cc8516<=i.address<=0x3cc855f])
verify_calls({0x64df480:0x6355830,0x64df4a0:0x635de30,0x64df490:0x141e251,
              0x64df498:0x141e264,0x64e9240:sort})
result = build()
assert result==build()
name,sym,base,visible,drift = result
print(name,sym)
assert len(base[0])==417 and len(visible[0])==418
print('stock and hidden control',len(base[0]),base[0].hex(),base[1])
compare(tree,visible,[('SpecFromIterNested',0x3dcbe40),alloc,('bulk_push',0x353a200),release,
                      ('insertion_sort_shift_left',0x4370010),('handle_alloc_error',0x64df490),
                      (sym,0x64e9240),release,resume])
compare(sort,drift,[error,alloc,('5drift4sort',0x3deffc0),release,error,resume,release,resume])
