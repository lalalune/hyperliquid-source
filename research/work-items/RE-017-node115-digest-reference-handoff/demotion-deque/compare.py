"""Bind deque cleanup to both demotion drains and their nested release paths."""
import runpy
import subprocess
import tempfile
from pathlib import Path

here = Path(__file__).resolve().parent
base = runpy.run_path(str(here.parent/'demotion-drain/check.py'))
body, decode, sha, dump = (base[k] for k in ('body','decode','sha','dump'))
assert __debug__
run = lambda *cmd: subprocess.check_output(cmd,text=True)
outer, guard, nested = 0x585c6e0,0x57e1410,0x57db080
panic, resume = 0x64df4c0,0x63f0a50


def build(src):
    with tempfile.TemporaryDirectory() as temp:
        srcpath = Path(temp)/'layout.rs'
        obj = Path(temp)/'layout.o'
        srcpath.write_text(src, encoding="utf-8")
        subprocess.run(['rustc','--crate-type=lib','--emit=obj','-Copt-level=3',
                        '-Clink-dead-code',srcpath,'-o',obj],check=True)
        symbols = run('nm','-S',obj).splitlines()
        rel = run('readelf','-Wr',obj)
        result = {}
        for a,pattern in [(outer,'_ZN94_$LT$alloc..collections..vec_deque..VecDeque'),
                          (guard,'Dropper$LT$layout..Row'),(nested,'drop_in_place$LT$layout..Nested')]:
            name, = [l.split()[-1] for l in symbols if pattern in l and int(l.split()[1],16)>1]
            section='.text.'+name
            out=Path(temp)/'extract'
            subprocess.run(['objcopy','--dump-section',section+'='+str(out),obj],check=True)
            lines=rel.split("Relocation section '.rela"+section+"'")[1].split('\n\n')[0].splitlines()[2:]
            result[a]=(out.read_bytes(),section,[l.split() for l in lines])
        return result


def compare(a,b,compiled):
    raw,_,rels=compiled[a]
    assert len(raw)==len(b)
    calls={}
    for k,i in decode(a,b).items():
        if i.mnemonic!='call':
            continue
        if i.imm_size:
            calls[k+i.imm_offset]=(i.operands[0].imm,'R_X86_64_PLT32')
        else:
            assert 'rip' in i.op_str
            calls[k+i.disp_offset]=(i.address+i.size+i.disp,'R_X86_64_GOTPCREL')
    assert len(calls)==len(rels)
    result=bytearray(b)
    for offset,_,kind,_,sym,sign,addend in rels:
        pos=int(offset,16)
        dest,expected=calls.pop(pos)
        assert kind==expected and (sign,addend)==('-','4')
        if dest==panic:
            assert sym.endswith('16panic_in_cleanup')
        elif dest==resume:
            assert sym=='_Unwind_Resume'
        else:
            assert dest in (nested,guard) and sym==compiled[dest][1]
        assert raw[pos:pos+4]==bytes(4)
        result[pos:pos+4]=bytes(4)
    assert not calls and result==raw


if __name__=='__main__':
    print(sha(base['data']),base['cs'].__version__,base['rels'])
    print(run('rustc','-Vv').strip())
    src=(here/'layout.rs').read_text(encoding="utf-8")
    compiled=build(src)
    assert compiled==build(src)
    print('layout.rs',sha(src.encode()),'two equal builds')
    wrong=build(src.replace('[u64; 4]', '[u64; 5]'))
    for d,g in [(0x5252bc0,0x51c0b00),(0x52546f0,0x51c0e20)]:
        for addr,target in [(d,g),(g,None)]:
            base['normalized'](addr,body(addr),target)
            print('caller',hex(addr),hex(addr+0xde),hex(outer))
    for a in (outer,guard,nested):
        dump(a)
        raw,name,rels=compiled[a]
        print(name,len(raw),sha(raw),raw.hex())
        for row in rels:
            print(' '.join(row))
        b=body(a)
        if a==nested:
            assert len(raw)!=len(b)
            print('unmatched nested extents',len(raw),len(b))
            continue
        compare(a,b,compiled)
        print('raw differing offsets',[i for i,(x,y) in enumerate(zip(raw,b)) if x!=y])
        print('normalized equal',len(raw))
        for k in range(len(b)):
            bad=bytearray(b)
            bad[k]^=1
            try:
                compare(a,bad,compiled)
            except (AssertionError,KeyError):
                continue
            raise ValueError(k)
        assert wrong[a][0]!=raw
        print('rejected',len(b),'byte mutations and changed row prefix')
    ops=decode(nested,body(nested))
    for k,expected in [(0x5b,'imul rsi, rax, 0x68'),(0xfd,'shl rax, 5'),
                       (0x101,'lea rsi, [rax + rax*2]')]:
        assert ops[k].mnemonic+' '+ops[k].op_str==expected
    for k in (0x61,0x110):
        i=ops[k]
        assert i.address+i.size+i.disp==0x64df4a0
    for k,count,leaf in [(0x96,0x482,0x488),(0x136,0x3fe,0x400)]:
        a=ops[k].operands[0].imm
        assert a in (0x51dfbc0,0x51dda90)
        print('iterator',hex(a),hex(base['frames'][a]),sha(body(a)))
        ins=decode(a,body(a))
        assert ins[0x40].op_str==f'ecx, word ptr [rdi + {count:#x}]'
        for reg,value in [('eax',leaf),('esi',leaf+96)]:
            assert any(i.mnemonic=='mov' and i.op_str==f'{reg}, {value:#x}' for i in ins.values())
        for i in ins.values():
            if i.mnemonic in ('movzx','mov') and any(hex(v) in i.op_str for v in (count,leaf,leaf+96)):
                print(hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str)
