"""Compare GNU ld output to the linked funding collector and the LLD control."""
from pathlib import Path
from hashlib import sha256
from struct import unpack_from
import subprocess
import sys

here = Path(__file__).resolve().parent
sys.path.insert(0, str(here.parent/'key-unwind'))
from pads import img, slots, data, metadata, inline

work = Path(sys.argv[1])
obj, = sorted((work/'collector/release/deps').glob('exch.exch.*-cgu.5.rcgu.o'))
so = work/'collector/release/libexch.so'
symbol, = [s.split()[2] for s in subprocess.check_output(['nm',obj],text=True).splitlines()
           if '82c6d54267b1547a' in s]
print('RE-010 #3919 #115', sha256(img.blob).hexdigest(), symbol)
print('object',sha256(obj.read_bytes()).hexdigest())
defs = {'rust_eh_personality':slots[0x64efa28]}
fields = {}
for line in (work/'inline').read_text().splitlines():
    if line.startswith('0x22c'):
        va, kind, add, name, role, address = line.split()
        dest = int(address,16)
        assert add == '-4' and kind in ('4','9')
        defs[name] = dest if kind == '4' else slots[dest]
        fields[int(va,16)] = (kind, dest, name)
assert len(fields) == 10
for name, addr in defs.items():
    print('defsym',name,hex(addr))


def section(path, name):
    return subprocess.check_output(['objcopy','-O','binary','-j',name,path,'/dev/stdout'])


def i32(b, pos):
    return unpack_from('<i',b,pos)[0]


def compare(actual, target, offsets):
    assert len(actual) == len(target)
    diff = [i for i,(a,b) in enumerate(zip(actual,target)) if a != b]
    print('equal',len(target)-len(diff),'of',len(target),'different',diff)
    assert set(diff) <= {i+j for i in offsets for j in range(4)}


frame, table = metadata(inline, True)
code = data(inline,img.exact_fde(inline)[1]-inline)
print('target text',code.hex())
assert len(frame) == 84 and len(code) == 568
for ld, cmd, prefix, size in [('bfd',['ld'],0,84),('lld',[sys.argv[2],'-flavor','gnu'],24,88)]:
    out = work/ld
    def link(values, script):
        subprocess.run(cmd+['--gc-sections','-T',script,'-e',symbol,obj,'-o',out]
                       + ['--defsym='+k+'='+hex(v) for k,v in values.items()],check=True)
    link(defs,here/'layout.ld')
    eh, lsda, text, got, ref = [section(out,n) for n in
                                ('.eh_frame','.gcc_except_table','.text','.got','.personality')]
    print(ld, 'eh',eh.hex(),'lsda',lsda.hex(),'got',got.hex(),'ref',ref.hex())
    print(ld,'text',text.hex())
    cie = eh[prefix:prefix+32]
    f = eh[prefix+32:prefix+32+size]
    va = 0x10ebc48+prefix
    assert i32(f,0)+4 == len(f) == size
    assert va+4-i32(f,4) == va-32
    assert va-32+19+i32(cie,19) == 0x64efa28
    assert int.from_bytes(ref,'little') == slots[0x64efa28] == 0x5cad7b0
    compare(cie,data(0x103d604,32),[19])
    assert va+8+i32(f,8) == inline and i32(f,12) == len(code)
    assert va+17+i32(f,17) == 0x2098e8 and lsda == table
    print(ld,'FDE',hex(va),size,'LSDA equal',len(table))
    if ld == 'bfd':
        compare(f,frame,[4])
    else:
        assert f[21:] == frame[21:]+bytes(4)
        print('extent mismatch retained',size,len(frame))
    indirect = []
    for addr,(kind,dest,name) in fields.items():
        pos = addr-inline
        operand = addr+4+i32(text,pos)
        assert addr+4+i32(code,pos) == dest
        if kind == '9':
            indirect.append(pos)
            off = operand-0x64df480
            assert 0 <= off <= len(got)-8 and off%8 == 0
            assert unpack_from('<Q',got,off)[0] == slots[dest] == defs[name]
        else:
            assert operand == dest == defs[name]
        print(hex(addr),kind,hex(operand),hex(dest),hex(defs[name]))
    assert len(indirect) == 4
    compare(text,code,indirect)
    # Change the symbol value without moving its GOT slot.
    link(dict(defs,_rjem_malloc=defs['_rjem_malloc']+8),here/'layout.ld')
    assert section(out,'.text') == text
    assert section(out,'.got') != got
    print(ld,'wrong malloc detected only via GOT')
    bad = work/'moved.ld'
    bad.write_text((here/'layout.ld').read_text().replace('0x2098e8','0x2098ec'))
    link(defs,bad)
    changed = section(out,'.eh_frame')
    assert section(out,'.gcc_except_table') == lsda
    assert va+17+i32(changed,prefix+32+17) == 0x2098ec
    compare(changed,eh,[prefix+32+17])
    print(ld,'moved LSDA detected via FDE')
    link(defs,here/'layout.ld')
