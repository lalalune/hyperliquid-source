"""Check both reserve_rehash calls to prepare_resize cleanup."""
import tempfile
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import guard
from guard import edges, r

W = 0x3ddd030


def decode(data,va,target):
    cs = edges.cs
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    code = list(md.disasm(data,va))
    assert sum(x.size for x in code) == len(data)
    assert len(code) == 43+target
    # Same layout arithmetic under two different register allocations.
    m,a,p,b,o,c,ct = (("rcx","rax","rdx","rsi","rdx","rdi","rcx") if target else
                      ("rdx","rcx","rsi","r8","rdi","rax","rdi"))
    ret = 33+target
    def at(j):
        return hex(code[j].address)
    expected = [
        "push rax",f"mov {m}, qword ptr [rdi + 0x20]",f"test {m}, {m}",f"je {at(ret)}",
        f"cmp {m}, -1",f"je {at(ret+2)}",f"mov {a}, qword ptr [rdi + 0x10]",
        f"mov {p}, {a}",f"sub {p}, 1",f"jb {at(ret+4)}",f"cmp {m}, -0x12",
        f"ja {at(ret+6)}",f"test {p}, {p}",f"js {at(ret+8)}"]
    ctrl = f"mov {c}, qword ptr [rdi + 0x18]"
    if not target:
        expected.append(ctrl)
    expected += [f"lea {b}, [{m} + 1]",f"imul {b}, qword ptr [rdi + 8]",f"add {b}, {p}",
                 f"mov {o}, {a}",f"neg {o}",f"and {o}, {b}",f"lea rsi, [{m} + {o}]",
                 "add rsi, 0x11"]
    if target:
        expected += ["test rsi, rsi",f"je {at(ret)}",ctrl]
    expected += [f"sub {c}, {o}",f"tzcnt {ct}, {a}","xor edx, edx",f"cmp {a}, rsi",
                 f"cmova edx, e{ct[1:]}",f"cmp {a}, 0x11",f"cmovae edx, e{ct[1:]}"]
    if not target:
        expected.append("mov rdi, rax")
    expected.append("pop rax")
    assert [x.mnemonic+" "+x.op_str for x in code[:ret-1]] == expected
    assert code[ret].bytes+code[ret+1].bytes == b"\x58\xc3"
    refs = [code[ret-1]]+code[ret+2:]
    assert [x.bytes[:-4].hex() for x in refs] == ["ff25"]+["488d3d","ff15"]*4
    return [(x.address-va+x.size-4,x.address+x.size+x.disp) for x in refs]


def inspect(e,t,f):
    s,a,v,b = guard.reserve(e,t,f)
    u,n = guard.cleanup(e,s,a,v,b,1557,0x3ee151e-v,W,"prepare_resize")
    assert (u,n) == guard.cleanup(e,s,a,v,b,1915,0x3ee164a-v,W,"prepare_resize")
    assert n == 160 and f[W]["end"]-W == 162
    assert a[0x2f5b4-s:0x2f5c6-s] == b[0x3ee1335-v:0x3ee1347-v] == bytes.fromhex(
        "48c74424200800000048c744242810000000")
    print("layout",a[0x2f5b4-s:0x2f5c6-s].hex())
    for data,start,end in [(a,0x2f74d-s,1556),(b,0x3ee14f1-v,0x3ee151d-v)]:
        md = edges.cs.Cs(edges.cs.CS_ARCH_X86, edges.cs.CS_MODE_64)
        swap = list(md.disasm(data[start:end],0))
        load,ptr,mask,save = swap[:4]
        assert load.mnemonic == save.mnemonic and load.mnemonic in ("movups","movdqu")
        assert load.op_str == "xmm0, xmmword ptr [rbx]"
        assert ptr.mnemonic == mask.mnemonic == "mov"
        assert ptr.op_str == "qword ptr [rbx], r12"
        assert mask.op_str in ("qword ptr [rbx + 8], rcx","qword ptr [rbx + 8], rbp")
        assert save.op_str == "xmmword ptr [rsp + 0x30], xmm0"
        print("swap",data[start:end].hex())
    x,y = e.read(u,n),t.read(W,162)
    print("probe",x.hex(),"target",y.hex())
    left,right = decode(x,u,False),decode(y,W,True)
    fields = {i:(k,d,name,base) for i,k,d,name,base,_ in r.fields(e,u,n)}
    for j,((i,l),(off,h)) in enumerate(zip(left,right)):
        k,d,name,base = fields.pop(i)
        print(i,off,k,d,hex(l),hex(h))
        if j%2:
            assert k == 2 and base+d+4 == l
            guard.location(e,t,l,h)
        else:
            assert k == 9 and d == -4 and e.relative(l) == base
            label,dest = [("_rjem_sdallocx",0x635de30),("panic_const_add_overflow",0x1681da0),
                          ("panic_const_sub_overflow",0x1681e40)][0 if not j else 1+(j//2-1)%2]
            assert label in name and t.relative(h) == dest
            print(label,hex(base),hex(dest))
    assert not fields
    for idx in (8,9,10,11,13,15,19,21,22,23,25,28,30):
        md = edges.cs.Cs(edges.cs.CS_ARCH_X86,edges.cs.CS_MODE_64)
        q = list(md.disasm(y,W))[idx]
        bad = bytearray(y)
        bad[q.address-W+q.size-1] ^= 1
        try:
            decode(bytes(bad),W,True)
        except AssertionError:
            continue
        raise AssertionError(idx)
    print("rejected 13 target operand changes")
    largest = ((1<<63)-1-16)//9
    assert (1<<59) <= largest < (1<<60)
    for buckets in (4,8,16,32,1024,1<<59):
        offset = (buckets*8+15)&-16
        size = offset+buckets+16
        assert 16 <= size < 1<<63 and offset == buckets*8
        print("buckets offset size flags",buckets,offset,size,0)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(dir=r.root/"work") as tmp:
        edges.pair(r.build(Path(tmp)/"one"),r.build(Path(tmp)/"two"),inspect)
