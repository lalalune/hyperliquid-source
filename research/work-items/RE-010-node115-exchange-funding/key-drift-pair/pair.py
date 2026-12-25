"""Static joint link of the Rust funding collector and driftsort_main."""
from pathlib import Path
from hashlib import sha256
from struct import unpack_from
from subprocess import check_output, run
import sys

here = Path(__file__).resolve().parent
sys.path.insert(0,str(here.parent/'key-unwind'))
from pads import img, data, slots, metadata, inline, sort

w = Path(sys.argv[1])
deps = w/'collector/release/deps'
caller, = deps.glob('exch.exch.*-cgu.5.rcgu.o')
callee, = deps.glob('exch.base-*-cgu.3.rcgu.o.rcgu.o')
print('RE-010 #3919 #115',sha256(img.blob).hexdigest())
for obj in caller,callee:
    print(obj.name,sha256(obj.read_bytes()).hexdigest())

def symbol(obj, key, kind):
    name, = [s.split()[-1] for s in check_output(['nm',obj],text=True).splitlines()
             if key in s and s.split()[-2] == kind]
    return name

entry = symbol(caller,'82c6d54267b1547a','T')
main = symbol(callee,'805110d2fd54bcc0','T')
assert main == symbol(caller,'driftsort_main','U')
inner = symbol(callee,'drift4sort','U')
defs = {'rust_eh_personality':slots[0x64efa28], inner:0x4f619f0}
for line in (w/'inline').read_text().splitlines():
    if line.startswith('0x22c'):
        addr,kind,add,name,role,dest = line.split()
        if name != main:
            defs[name] = slots[int(dest,16)] if kind == '9' else int(dest,16)
for k,v in defs.items():
    print('defsym',k,hex(v))

def i32(b,p):
    return unpack_from('<i',b,p)[0]

def section(out,name):
    return check_output(['objcopy','-O','binary','-j','.'+name,out,'/dev/stdout'])

def calls(out,va,name,expected):
    body = section(out,name)
    target = data(va,img.exact_fde(va)[1]-va)
    assert len(body) == len(target)
    got = section(out,'got')
    print(name,hex(va),'linked',body.hex(),'target',target.hex())
    changed = {i for i,(x,y) in enumerate(zip(body,target)) if x != y}
    print('equal',len(body)-len(changed),'of',len(body),'different',sorted(changed))
    allowed = set()
    for off in expected:
        pc = va+off+4
        arg = pc+i32(body,off)
        orig = pc+i32(target,off)
        if target[off-2:off] == b'\xff\x15':
            index = arg-0x64df480
            assert 0 <= index <= len(got)-8 and index%8 == 0
            resolved = unpack_from('<Q',got,index)[0]
            assert resolved == slots[orig]
            allowed.update(range(off,off+4))
        else:
            assert target[off-1] == 0xe8 and arg == orig
            resolved = arg
        print('call field',hex(va+off),hex(orig),hex(arg),hex(resolved))
    assert changed <= allowed

def compare_frames(out,order,prefix,sizes):
    eh = section(out,'eh_frame')
    print('eh',eh.hex(),'got',section(out,'got').hex())
    base = 0x103d604
    cie = eh[prefix:prefix+32]
    assert cie[:19]+cie[23:] == data(base,19)+data(base+23,9)
    assert base+prefix+19+i32(cie,19) == base+19+i32(data(base,32),19) == 0x64efa28
    assert int.from_bytes(section(out,'personality'),'little') == slots[0x64efa28]
    print('shared CIE',hex(base+prefix),'raw equal',cie==data(base,32))
    pos = prefix+32
    for a in order:
        name,lsda,target_va = {inline:('collector',0x2098e8,0x10ebc48),
                               sort:('sort',0x384fb8,0x130fa00)}[a]
        target,table = metadata(a,True)
        assert target == data(target_va,len(target)) and target_va+4-i32(target,4)==base
        assert target_va+17+i32(target,17)==lsda
        assert section(out,name+'_lsda')==table
        size = i32(eh,pos)+4
        frame = eh[pos:pos+size]
        va = base+pos
        assert size == sizes[a] and frame[16]==4
        assert va+4-i32(frame,4)==base+prefix
        assert va+8+i32(frame,8)==a and i32(frame,12)==img.exact_fde(a)[1]-a
        assert va+17+i32(frame,17)==lsda
        assert frame[21:]==target[21:]+bytes(size-len(target))
        print(name,'linked FDE',hex(va),size,'target',len(target),'LSDA equal',len(table))
        if size==len(target):
            diff = [i for i in range(size) if frame[i]!=target[i]]
            assert set(diff) <= set(range(4,12))|set(range(17,21))
            print('frame equal',size-len(diff),'different',diff)
        pos += size
    assert not any(eh[pos:])

if __name__ == '__main__':
    for ld, cmd in [('bfd',['ld']),('lld',[sys.argv[2],'-flavor','gnu'])]:
        for reverse in (False,True):
            objs = [callee,caller] if reverse else [caller,callee]
            out = w/(ld+'-pair')
            def link(script):
                run(cmd+['--gc-sections','-T',script,'-e',entry,*objs,'-o',out]
                    + ['--defsym='+k+'='+hex(v) for k,v in defs.items()],check=True)
            print(ld,'reverse',reverse)
            link(here/'pair.ld')
            assert symbol(out,'805110d2fd54bcc0','T') == main
            order = [sort,inline] if reverse else [inline,sort]
            sizes = {inline:88,sort:80}
            if ld=='bfd':
                sizes[order[-1]] -= 4
            compare_frames(out,order,0 if ld=='bfd' else 24,sizes)
            calls(out,inline,'collector',[int(s.split()[0],16)-inline for s in
                  (w/'inline').read_text().splitlines() if s.startswith('0x22c')])
            calls(out,sort,'sort',[0x73,0x82,0xa9,0xc4,0xe3,0xf7,0x109,0x111])
            before = section(out,'collector')
            got = section(out,'got')
            bad = w/'move-sort.ld'
            bad.write_text((here/'pair.ld').read_text().replace('0x4f3a3e0','0x4f3a3f0'))
            link(bad)
            assert section(out,'collector') == before
            moved = section(out,'got')
            assert got.count(sort.to_bytes(8,'little'))==1
            assert moved==got.replace(sort.to_bytes(8,'little'),(sort+16).to_bytes(8,'little'))
            print('shifted sort by 16 detected only through slot at collector call')
            link(here/'pair.ld')
