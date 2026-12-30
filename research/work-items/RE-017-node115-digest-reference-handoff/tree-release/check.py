"""RE-009 history tree release before unwrap, static only."""
from pathlib import Path
from tempfile import TemporaryDirectory
import runpy
import subprocess

here = Path(__file__).resolve().parent
prev = runpy.run_path(str(here.parent/'history-frames/check.py'))
base, run, sha, data, word, record, body, decode = (
    prev[k] for k in 'base run sha data word record body decode'.split())
a = 0x52505f0
assert __debug__


def build():
    # Retain the exact nested layout and allocator. Omit unrelated exports
    # so rustc inlines the nested drops into drop_key_val.
    s = (here.parent/'history-iterators/layout.rs').read_text(encoding="utf-8")
    s = s[:s.index('#[no_mangle]')] + s[s.index('struct SizedRelease;'):s.index('pub fn next_large')]
    s = s[:s.rindex('#[no_mangle]')] + (here.parent/'tree-advance/layout.rs').read_text(encoding="utf-8")
    cmd = ['rustc','--crate-type=staticlib','--emit=obj','-Clto=thin','-Coverflow-checks=yes',
           '-Csave-temps','-Copt-level=3','-Cllvm-args=-dse-memoryssa-walklimit=1','tree.rs']
    with TemporaryDirectory(dir='work') as td:
        root = Path(td)
        (root/'tree.rs').write_text(s, encoding="utf-8")
        subprocess.run(cmd,cwd=root,check=True)
        obj, = root.glob('*tree*-cgu.*.rcgu.o')
        rel = run('readelf','-Wr',obj)
        def section(name):
            out = root/'section'
            run('objcopy','--dump-section',name+'='+str(out),obj)
            b = out.read_bytes()
            out.unlink()
            return b
        def rows(name):
            part = rel.split("Relocation section '.rela"+name+"'")[1].split('\n\n')[0]
            return [l.split() for l in part.splitlines()[2:]]
        drop, = rows('.text.destructor')
        key, = [r for r in rows(drop[4]) if 'drop_key_val' in r[4]]
        assert drop[2]=='R_X86_64_PC32' and key[2]=='R_X86_64_PLT32'
        name = key[4]
        refs = [r for r in rows(name) if int(r[0],16)>=0x675]
        table = '.gcc_except_table.'+name[6:]
        eh = section('.eh_frame')
        pc, = [int(r[0],16) for r in rows('.eh_frame') if r[4]==name]
        ls, = [r for r in rows('.eh_frame') if int(r[0],16)==pc+9]
        assert int(ls[0],16)==pc+9 and ls[2]=='R_X86_64_PC32'
        index = int(ls[1],16) >> 32
        symbol, = [l.split() for l in run("readelf","-Ws",obj).splitlines() if l.strip().startswith(str(index)+":")]
        assert symbol[3]=="SECTION" and ls[5:]==["+","0"]
        header, = [l for l in run("readelf","-WS",obj).splitlines() if l.strip().startswith(f"[{int(symbol[6]):2d}]")]
        fields = header.split("]",1)[1].split()
        full, = [l.split() for l in run("objdump","-h",obj).splitlines() if table in l]
        assert full[1]==table and int(full[5],16)==int(fields[3],16) and int(fields[4],16)==24
        assert word(eh,pc+4)==len(section(name))
        return (cmd,sha(s.encode()),drop,key,refs,section(name),section(table),section(refs[1][4]),ls)


def tables(t, start, ops):
    assert len(t)==24 and t[:4]==bytes.fromhex('ffff0111') and t[21:]==bytes(3)
    stream = iter(t[4:21])
    def take():
        k = next(stream)
        return k if k<128 else k-128+128*next(stream)
    rows = [[take() for _ in range(4)] for _ in range(3)]
    assert list(stream)==[]
    assert rows==[[0,start+25,0,0],[start+25,13,start+82,0],[start+65,13,start+80,0]]
    for k,n,pad,_ in rows[1:]:
        assert ops[k].mnemonic=='lea' and ops[k+7].mnemonic=='call'
        assert ops[k+7].size==n-7 and ops[pad].mnemonic=='ud2'
    return rows


def branches(raw, addr, start, reg, jumps):
    ops = decode(addr,raw)
    for j,disp,dst in zip(jumps,(0x160,0),(start,start+40)):
        ins = ops[j]
        assert ins.mnemonic=='je' and ins.operands[0].imm==addr+dst
        assert ops[j-3].mnemonic=='test' and ops[j-3].op_str==reg+', '+reg
        load = ops[j-(10 if disp else 6)]
        assert load.mnemonic=='mov' and load.op_str==reg+', qword ptr [rdi'+(' + 0x160' if disp else '')+']'
        print(hex(load.address),load.op_str,ins.bytes.hex(),hex(addr+dst))
    return ops


result = build()
assert result==build()
cmd,digest,drop,key,refs,raw,lsda,location,ls = result
print(sha(data),run('rustc','-Vv').strip(),base['cs'].__version__,run('readelf','--version').splitlines()[0])
print(cmd,digest,drop,key,ls)
code = body(a)
assert len(code)==1920 and len(raw)==1737
f = 0x13371a8
frame = record(data,f)
assert f+8+word(frame,8)==a and word(frame,12)==len(code) and frame[16]==4
assert f+17+word(frame,17)==0x39bbd0
print('FDE',hex(f),frame.hex())
target_table = data[0x39bbd0:0x39bbe8]
for b,addr,start,reg,jumps,t in [(code,a,0x72c,'r15',(0x1ca,0x406),target_table),(raw,0,0x675,'rbx',(0x16a,0x476),lsda)]:
    ops = branches(b,addr,start,reg,jumps)
    print(hex(addr),len(b),sha(b),b[start:].hex(),t.hex(),tables(t,start,ops))
    for k in range(24):
        bad = bytearray(t)
        bad[k] ^= 1
        try:
            tables(bad,start,ops)
        except (AssertionError,StopIteration):
            continue
        raise AssertionError(k)
assert location==data[0x64a36e8-8192:0x64a36e8-8192+24]
print('location',location.hex())
lines = [l.split() for l in base['read']('-Wr').splitlines() if l.startswith(('00000000064df4a0 ','00000000064df830 ','00000000064a36e8 '))]
assert {int(r[0],16):int(r[3],16) for r in lines if r[2]=='R_X86_64_RELATIVE'}=={
    0x64df4a0:0x635de30,0x64df830:0x1680c10,0x64a36e8:0x43a956}
print(lines)
expected = bytearray(raw[0x675:])
assert len(refs)==6
for r,k in zip(refs,(21,28,34,61,68,74)):
    pos,_,kind,_,sym,sign,n = r
    assert int(pos,16)==0x675+k and (sign,n)==('-','4') and expected[k:k+4]==bytes(4)
    dest = {21:0x64df4a0,28:0x64a36e8,34:0x64df830}[k%40]
    assert kind==('R_X86_64_PC32' if k%40==28 else 'R_X86_64_GOTPCREL')
    assert {21:sym=='release',28:sym.startswith('.data.rel.ro.'),34:sym.endswith('13unwrap_failed')}[k%40]
    print(r,hex(dest))
    expected[k:k+4]=(dest-(a+0x72c+k+4)).to_bytes(4,'little',signed=True)
target = code[0x72c:]
assert target==expected
for k in range(len(target)):
    changed = bytearray(target)
    changed[k] ^= 1
    assert changed!=expected
print('tail raw',sum(x==y for x,y in zip(raw[0x675:],target)),'resolved',len(target),'negative bytes',len(target)+48)
