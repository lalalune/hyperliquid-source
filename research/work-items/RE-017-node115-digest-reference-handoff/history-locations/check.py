"""Trace both history iterator panic sites through their actual core objects."""
from pathlib import Path
import runpy
import struct
import subprocess
import tempfile

here = Path(__file__).resolve().parent
prior = runpy.run_path(str(here.parent / 'history-iterators/check.py'))
base, run, sha, body, decode, large, small = (
    prior[k] for k in 'base run sha body decode large small'.split())
data = base['data']
assert __debug__
print(sha(data), base['cs'].__version__, run('rustc','-Vv').strip())
sections = base['read']('-WS')
for name, delta in [('.rodata',0),('.data.rel.ro',8192)]:
    row, = [l.split() for l in sections.splitlines() if ' '+name+' ' in l]
    print(row)
    assert int(row[3],16)-int(row[4],16) == delta
links = {}
for line in base['read']('-Wr').splitlines():
    r = line.split()
    if len(r) == 4 and r[2] == 'R_X86_64_RELATIVE':
        links[int(r[0],16)] = int(r[3],16)


def edge(ptr, dest):
    def resolves(key, addend):
        return key == ptr and links.get(key) == addend
    assert resolves(ptr,dest)
    assert not resolves(ptr+8,dest) and not resolves(ptr,dest ^ 1)
    print('RELATIVE',hex(ptr),hex(links[ptr]),'rejected shifted slot and changed addend')


def section(obj, name):
    out = obj.parent/'bytes'
    run('objcopy','--dump-section',name+'='+str(out),obj)
    b = out.read_bytes()
    out.unlink()
    return b


def records(rel, name):
    rows = rel.split("Relocation section '.rela"+name+"'")[1].split('\n\n')[0]
    return {int(l.split()[0],16):l.split()[2:] for l in rows.splitlines()[2:]}


def ref(ops, pos):
    i, = [i for k,i in ops.items() if 'rip' in i.op_str and k+i.disp_offset == pos]
    assert i.disp_size == 4
    print(hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str)
    return i.address+i.size+i.disp


def equal(target, source):
    assert target == source
    for k in range(len(target)):
        changed = bytearray(target)
        changed[k] ^= 1
        assert changed != source
    print('equal',len(target),'one-bit negatives',len(target),target.hex())


with tempfile.TemporaryDirectory(dir='work') as td:
    root = Path(td)
    src = (here.parent/'history-iterators/layout.rs').read_bytes()
    print('layout',sha(src))
    (root/'layout.rs').write_bytes(src)
    subprocess.run(['rustc','--crate-type=staticlib','--emit=obj','-Copt-level=3',
                    '-Clto=thin','-Coverflow-checks=yes','-Csave-temps',
                    '-Cllvm-args=-dse-memoryssa-walklimit=1','layout.rs'],cwd=root,check=True)
    obj, = sorted(root.glob('*layout*-cgu.*.rcgu.o'))
    rel = run('readelf','-Wr',obj)
    built,_ = prior['build'](src.decode())
    locations = {}
    for a in (large,small):
        name, raw, _ = built[a]
        assert section(obj,name) == raw
        rs = records(rel,name)
        ops = decode(a,body(a))
        assert ops[0x22].op_str == 'dword ptr [rsi], 1'
        branch = 0x20a if a == large else 0x206
        assert ops[0x200].op_str == ('r15, qword ptr [rdi + 0x160]' if a == large else 'r15, qword ptr [rdi]')
        assert ops[branch-3].op_str == 'r15, r15'
        assert ops[branch].mnemonic == 'je' and ops[branch].operands[0].imm == a+0x373
        for k in (0x22,0x25,0x200,branch-3,branch):
            i = ops[k]
            print(hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str)
            assert raw[k:k+i.size] == i.bytes
        assert ops[0x25].mnemonic == 'jne' and ops[0x25].operands[0].imm == a+0x39b
        assert ops[0x386].mnemonic == 'call' and ref(ops,0x388) == 0x64df4a0
        for pos, va in [(0x38f,0x64a36e8),(0x39e,0x64a37a8)]:
            loc = rs[pos][2]
            assert rs[pos][0] == 'R_X86_64_PC32' and rs[pos][3:] == ['-','4']
            assert ref(ops,pos) == va and ref(ops,pos+6) == 0x64df830
            call = rs[pos+6]
            assert call[0] == 'R_X86_64_GOTPCREL' and call[3:] == ['-','4']
            assert call[2].endswith('6option13unwrap_failed')
            print(hex(a),hex(va),rs[pos],call)
            assert locations.setdefault(va,loc) == loc
            assert raw[pos-3:pos+12] == body(a)[pos-3:pos]+bytes(4)+body(a)[pos+4:pos+6]+bytes(4)+body(a)[pos+10:pos+12]
    assert len(set(locations.values())) == 2
    for va,loc in locations.items():
        r, = records(rel,loc).items()
        print(hex(va),loc,r)
        assert r == (0,['R_X86_64_64','0000000000000000','.rodata.str1.1','+','0'])
        slot = data[va-8192:va-8192+24]
        equal(slot,section(obj,loc))
        edge(va,0x43a956)
        print(struct.unpack('<QQII',slot))
        assert struct.unpack('<QQII',slot) == (0,95,*{0x64a36e8:(600,48),0x64a37a8:(198,39)}[va])
    path = section(obj,'.rodata.str1.1')
    assert len(path) == 96 and path.endswith(b'/btree/navigate.rs\0')
    equal(data[0x43a956:0x43a956+96],path)
    print(path)
    lib, = sorted(Path(run('rustc','--print','target-libdir').strip()).glob('libcore-*.rlib'))
    member, = [n for n in run('ar','t',lib).splitlines() if n.endswith('cgu.0.rcgu.o')]
    core = root/'core.o'
    core.write_bytes(subprocess.check_output(['ar','p',lib,member]))
    print(member,sha(core.read_bytes()))
    rel = run('readelf','-Wr',core)
    edge(0x64df830,0x1680c10)
    sym = call[2]
    for a,pos,slot,dest,suffix in [
        (0x1680c10,21,0x64df730,0x1680e60,'9panicking5panic'),
        (0x1680e60,14,0x64df6b8,0x1680e80,'9panicking9panic_fmt'),
        (0x1680e80,40,0x64e1f30,0x5c826c0,'17rust_begin_unwind')]:
        name = '.text.unlikely.'+sym
        raw = section(core,name)
        rs = records(rel,name)
        base['dump'](a)
        print(name,raw.hex(),rs)
        ops = decode(a,body(a))
        assert ref(ops,pos) == slot
        edge(slot,dest)
        if a == 0x1680c10:
            assert ref(ops,10) == 0x46e992
            assert rs[10][0] == 'R_X86_64_PC32' and rs[10][3:] == ['-','4']
            msg = section(core,rs[10][2])
            assert len(msg) == 43
            equal(data[0x46e992:0x46e992+43],msg)
            print(msg)
        assert set(rs) == ({10,21} if a == 0x1680c10 else {pos})
        sym = rs[pos][2]
        assert sym.endswith(suffix) and rs[pos][0] == 'R_X86_64_GOTPCREL' and rs[pos][3:] == ['-','4']
        normalized = bytearray(body(a))
        for k in rs:
            normalized[k:k+4] = bytes(4)
        print('raw equal',sum(x == y for x,y in zip(body(a),raw)),len(raw))
        equal(normalized,raw)
    # Displacements are masked only after checking the decoded address.
    for a,k in [(large,0x38f),(small,0x39e),(0x1680c10,10),(0x1680c10,21),
                (0x1680e60,14),(0x1680e80,40)]:
        bad = bytearray(body(a))
        bad[k] ^= 1
        assert ref(decode(a,bad),k) != ref(decode(a,body(a)),k)
        print('changed reference rejected',hex(a+k))
    assert dest in base['frames']
