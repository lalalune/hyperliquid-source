"""RE-008. Static product walk of the two nonempty iterator graphs."""
import sys
from pathlib import Path
import struct
import capstone as cs
from capstone.x86 import X86_REG_RIP

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / 'signer-sort-dispatch'))
from check import body, child, root, find, refs, sections, got, va, relative, sha

base = 0x3905690
target = body(base)
collector = child(root, 'SpecFromIter')
caller = body(0x3dbfff0)
edges = [(i,t,s) for i,t,s in refs[collector] if "dying_next" in s]
assert [i for i,_,_ in edges] == [128,1097,1671,1703]
key = find(edges[0][2].split('-')[0])
for i,t,s in edges:
    assert t=='PLT32' and s==key[1]+'-0x0000000000000004'
    assert sections[collector][i-1:i+4]==b'\xe8'+bytes(4)
    assert caller[i-1]==232 and 0x3dbfff0+i+4+struct.unpack_from('<i',caller,i)[0]==base
    print('caller',hex(0x3dbfff0+i-1),caller[i-1:i+4].hex(),s)
raw = sections[key]
assert len(raw)==len(target)==938
print('capstone',cs.__version__)
for label,b in [('raw',raw),('target',target)]:
    print(label,sha(b),b.hex())
got(0x64df830,0x1680c10)
free = 0x64df4a0
panic = 0x64df830
sites = [0x646ebc0,0x646ec38]
placed = bytearray(raw)
for (i,t,s),dest in zip(refs[key],[free]*4+[sites[0],panic,sites[1],panic],strict=True):
    print(hex(i),t,s,hex(dest))
    assert s.endswith('-0x0000000000000004') and raw[i:i+4]==bytes(4)
    if dest in sites:
        assert t=='PC32'
        loc = key[0],'.data.rel.ro.'+s.split('-')[0]
        assert sections[loc]==va(dest,24) and sections[loc][:8]==bytes(8)
        (j,kind,name),=refs[loc]
        assert j==0 and kind=='64'
        import subprocess
        row,=[line.split() for line in subprocess.check_output(["objdump","-t",key[0]],text=True).splitlines() if line.endswith(" "+name)]
        assert int(row[0],16)==0 and row[3]==".rodata.str1.1"
        path=sections[key[0],row[3]][:int(row[4],16)].removesuffix(b"\0")
        assert len(path)==struct.unpack_from('<Q',sections[loc],8)[0]
        assert path==va(relative[dest],len(path))
        print('location',sections[loc].hex(),hex(relative[dest]),path)
    else:
        assert t=='GOTPCREL' and ('_rjem_sdallocx' if dest==free else 'unwrap_failed') in s
    struct.pack_into('<i',placed,i,dest-base-i-4)
print('placed',placed.hex())
print('different bytes raw / placed',*[sum(a!=b for a,b in zip(data,target)) for data in (raw,placed)])
md=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_64)
md.detail=True

def decode(buf):
    ins={i.address-base:i for i in md.disasm(bytes(buf),base)}
    assert sum(i.size for i in ins.values())==938
    return ins

def next_op(ins,p):
    skipped=set()
    while ins[p].mnemonic in ('nop','jmp'):
        assert p not in skipped
        skipped.add(p)
        i=ins[p]
        p=i.operands[0].imm-base if i.mnemonic=='jmp' else p+i.size
    return p

def walk(buf,verbose=False):
    a,b=decode(placed),decode(buf)
    todo=[(0,0)]
    seen=set()
    while todo:
        x,y=todo.pop()
        x,y=next_op(a,x),next_op(b,y)
        if (x,y) in seen:
            continue
        seen.add((x,y))
        l,r=a[x],b[y]
        if verbose:
            print('%03x %03x'%(x,y),l.mnemonic,l.op_str or '-', '|',r.mnemonic,r.op_str or '-')
        u,v=x+l.size,y+r.size
        if x==0xcf and y==0x1cf:
            assert (0xcc,0x1cc) in seen and (0x38,0x13b) in seen
            assert a[0x38].op_str=="rax, [rsi + 0x10]" and a[0xc9].op_str=="xmm0, xmm0"
            # Only reached immediately after clearing [rsi+16..32].
            assert a[0xcc].bytes==b[0x1cc].bytes and a[0xcc].op_str=='xmmword ptr [rax], xmm0'
            assert placed[x:x+8].hex()=='488b46104c8b7618'
            assert buf[y:y+5].hex()=='4531f631c0'
            todo.append((x+8,y+5))
        elif l.mnemonic.startswith('j'):
            assert r.mnemonic.startswith('j')
            m,n=l.operands[0].imm-base,r.operands[0].imm-base
            if x==0x15:
                assert (l.mnemonic,r.mnemonic,m,n)==('je','je',0x149,0xa9)
            elif l.mnemonic==r.mnemonic:
                todo.append((m,n))
            else:
                assert (l.mnemonic,r.mnemonic) in [('jne','je'),('jae','jb')]
                todo.append((m,v))
                v=n
            todo.append((u,v))
        else:
            if any(o.type==cs.CS_OP_MEM and o.mem.base==X86_REG_RIP for o in l.operands):
                assert l.bytes[:-4]==r.bytes[:-4]
                assert l.address+l.size+l.disp==r.address+r.size+r.disp
            else:
                assert l.bytes==r.bytes,(hex(x),hex(y))
            if l.mnemonic not in ('ret','ud2'):
                todo.append((u,v))
    assert {(0x372,0x2cb),(0x399,0x399),(0x3a8,0x3a8),(0xcf,0x1cf)}<=seen
    return len(seen)

if __name__=='__main__':
    print('pairs',walk(target,True))
    for off in [0x15,0x32,0x1d0,0x215,0x2bb,0x38f,0x3a4]:
        bad=bytearray(target)
        bad[off]^=1
        try:
            walk(bad)
        except (AssertionError,KeyError):
            print('rejected',hex(base+off))
        else:
            raise AssertionError(hex(off))
