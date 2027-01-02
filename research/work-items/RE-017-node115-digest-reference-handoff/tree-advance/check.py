"""RE-009 outer history tree iterator and its two cleanup calls."""
from pathlib import Path
from tempfile import TemporaryDirectory
import runpy
import subprocess

here = Path(__file__).resolve().parent
frames = runpy.run_path(str(here.parent/'history-frames/check.py'))
it = runpy.run_path(str(here.parent/'history-iterators/check.py'))
body, decode, sha, base, run = (it[k] for k in 'body decode sha base run'.split())
a = 0x51dbd10
owner = 0x52505f0
desc = (0x132e908, 0x395c00, 'advance')
assert __debug__


def build(root):
    src = (here.parent/'history-iterators/layout.rs').read_bytes() + (here/'layout.rs').read_bytes()
    (root/'layout.rs').write_bytes(src)
    cmd = ['rustc','--crate-type=staticlib','--emit=obj','-Clto=thin',
           '-Coverflow-checks=yes','-Csave-temps','-Copt-level=3',
           '-Cllvm-args=-dse-memoryssa-walklimit=1','layout.rs']
    subprocess.run(cmd, cwd=root, check=True)
    obj, = sorted(root.glob('*layout*-cgu.*.rcgu.o'))
    rel = run('readelf','-Wr',obj)
    def rows(name):
        block = rel.split("Relocation section '.rela"+name+"'")[1].split('\n\n')[0]
        return [l.split() for l in block.splitlines()[2:]]
    call, = [r for r in rows('.text.advance') if 'dying_next' in r[4]]
    name = call[4]
    assert call[2]=='R_X86_64_PLT32' and 'dying_next' in name
    run('objcopy','--dump-section',name+'='+str(root/'raw'),obj)
    return sha(src),cmd,call,(name,(root/'raw').read_bytes(),rows(name))


def handoff(code):
    ops = decode(owner,code)
    for off in (0x1b,0x68):
        assert ops[off].mnemonic=='call' and ops[off].operands[0].imm==a
        assert ops[off+5].op_str=='rax, qword ptr [rsp + 0x10]'
        assert ops[off+10].mnemonic=='test' and ops[off+10].op_str=='rax, rax'
        assert ops[off+13].mnemonic=='je' and ops[off+13].operands[0].imm==owner+0x71d
    assert [(ops[k].mnemonic,ops[k].op_str) for k in (0x7b,0x80,0x84)]==[
        ('mov','rcx, qword ptr [rsp + 0x20]'),('shl','rcx, 6'),('lea','rbx, [rax + rcx]')]


if __name__=='__main__':
    print(sha(base['data']),base['cs'].__version__,run('rustc','-Vv').strip(),run('readelf','--version').splitlines()[0])
    with TemporaryDirectory(dir='work') as td, TemporaryDirectory(dir='work') as td2:
        result = build(Path(td))
        assert result == build(Path(td2))
        print(result[:3])
        frames['iters'].clear()
        frames['iters'][a] = desc
        digest,cmd,records = frames['build'](Path(td).resolve(),frames['iters'])
        assert (digest,cmd,records[a][0]) == (*result[:2],result[3][1])
        frames['compare'](a,desc,records[a])
    target = body(a)
    print('target',target.hex())
    name,raw,rows = result[3]
    refs = {k+i.disp_offset:i.address+i.size+i.disp for k,i in decode(a,target).items() if 'rip' in i.op_str}
    expected = bytearray(raw)
    for off,_,kind,_,sym,sign,n in rows:
        k = int(off,16)
        addr = refs.pop(k)
        print(off,kind,sym,hex(addr))
        assert (sign,n)==('-','4') and raw[k:k+4]==bytes(4)
        if kind=='R_X86_64_PC32':
            assert sym.startswith('.data.rel.ro.') and addr=={0x38f:0x64a36e8,0x39e:0x64a37a8}[k]
        else:
            assert kind=='R_X86_64_GOTPCREL'
            assert (sym=='release' and addr==0x64df4a0) or (sym.endswith('13unwrap_failed') and addr==0x64df830)
        expected[k:k+4]=(addr-a-k-4).to_bytes(4,'little',signed=True)
    assert not refs and len(rows)==8
    diff = lambda b:[i for i,v in enumerate(b) if v!=target[i]]
    print('raw',diff(raw),'resolved',diff(expected))
    assert len(diff(raw))==87 and len(diff(expected))==55
    assert all(0x5f<=k<0x8a or k==0x252 or 0x260<=k<0x2bd for k in diff(expected))
    for h in range(34):
        reads = [0x10000*(j+1)+0x430+(32 if j==0 else 0) for j in range(h)]
        stores = {0x100:0x10000,0x108:h,0x110:3,0x208:(h+1)*0x10000,0x210:0,0x218:0 if h else 4}
        for b in (target,raw):
            assert it['descent'](b,0x50,h)==(reads,stores)
    code = body(owner)
    assert len(code)==1920
    print('caller',hex(owner),sha(code),code[:0x88].hex(),code[0x71d:0x72c].hex())
    handoff(code)
    for k in (0x1c,0x69,0x2a,0x77,0x83):
        bad = bytearray(code)
        bad[k] ^= 1
        try:
            handoff(bad)
        except AssertionError:
            continue
        raise AssertionError(k)
    print('34 heights, 5 caller corruptions rejected')
