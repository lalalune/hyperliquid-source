"""Static nonce row growth call graph and complete ELF comparisons."""
from pathlib import Path
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import edges
from edges import r

FINISH = 0x43bd550
ERROR = 0x141e264
SITES = {
    FINISH: {111: ("_rjem_rallocx", 0x635a790), 125: ("_rjem_realloc", 0x635a7a0),
             168: ("_rjem_mallocx", 0x63577f0), 179: ("_rjem_malloc", 0x6355830)},
    ERROR: {11: ("capacity_overflow", 0x141e280), 17: ("handle_alloc_error", 0x141e251)},
    0x141e280: {7: ("literal", 0x456d73), 14: ("location", 0x63f3cf0),
                25: ("panic_fmt", 0x1680e80)},
    0x141e251: {15: ("rust_alloc_error_handler", 0x5c827a0)},
}


def inspect(e,t,f):
    edges.inspect(e,t,f)
    ins = r.entry.analyse(e,t,f)["helpers"][hex(edges.VA)]["compiled_start"]
    links = {i:(a,n) for i,_,_,_,a,n in r.fields(e,ins,1036)}
    assert links[744] == links[875]
    compiled = {FINISH:links[744], ERROR:links[974]}
    grow, size = links[828]
    wrapper = e.read(grow,size)
    target = t.relative(0x64e6288)
    assert target == 0x43bbb80 and f[target]["end"] == target+100 and size == 38
    body = t.read(target,100)
    assert body[53] == wrapper[4] == 0xe8
    assert r.entry.dest(body,target,54) == FINISH
    assert body[94:96] == wrapper[32:34] == b"\xff\x15"
    assert t.relative(r.entry.dest(body,target,96)) == ERROR
    assert e.relative(r.entry.dest(wrapper,grow,34)) == compiled[ERROR][0]
    inner = r.entry.dest(wrapper,grow,5)
    amortized = e.read(inner,125)
    [(off,k,d,name,sym,n)] = r.fields(e,inner,125)
    assert (off,k,d) == (67,4,-4) and "finish_grow" in name
    assert (sym,n) == compiled[FINISH] and r.entry.dest(amortized,inner,67) == sym
    print("grow_one",hex(target),body.hex(),hex(grow),wrapper.hex())
    print("grow_amortized prefix",hex(inner),amortized.hex())
    # Decode only the arithmetic slices, never run either ELF.
    md = edges.cs.Cs(edges.cs.CS_ARCH_X86, edges.cs.CS_MODE_64)
    md.detail = True
    def arithmetic(data,expected):
        code = list(md.disasm(data,0))
        assert [(x.mnemonic,x.op_str) for x in code] == expected
        return code[-3].operands[1].imm,code[-2].operands[1].imm

    limit,floor = arithmetic(body[10:31], [
        ("mov","rsi, qword ptr [rdi]"), ("lea","rax, [rsi + rsi]"),
        ("cmp","rax, 5"), ("mov","r14d, 4"), ("cmovae","r14, rax")])
    assert wrapper[1:4] == bytes.fromhex("488b37")
    threshold,minimum = arithmetic(amortized[10:41], [
        ("inc","rsi"), ("mov","rax, qword ptr [rdi]"), ("lea","rcx, [rax + rax]"),
        ("cmp","rsi, rcx"), ("cmovbe","rsi, rcx"), ("cmp","rsi, 5"),
        ("mov","r14d, 4"), ("cmovae","r14, rsi")])
    maximum = ((1<<63)-1)//64
    for cap in (0,1,2,3,4,maximum//2,maximum//2+1,maximum):
        actual = cap*2 if cap*2 >= limit else floor
        candidate = max(cap+1,cap*2)
        requested = candidate if candidate >= threshold else minimum
        assert actual == requested
        print("capacity",cap,actual,"fits",actual <= maximum)
    assert body[58:64] == bytes.fromhex("833c24017414")
    assert amortized[71:77] == bytes.fromhex("803c24007412")
    layout = bytes.fromhex("41b80800000041b940000000")
    assert body[38:50] == amortized[48:60] == layout
    assert body[64:76] == amortized[95:107]
    print("alignment 8 stride 64 success stores",body[64:76].hex())
    for va,sites in SITES.items():
        start,size = compiled[va]
        assert f[va]["end"] == va+size
        a,b = e.read(start,size),t.read(va,size)
        print("full",hex(start),hex(va),size,a.hex(),b.hex())
        fields = list(r.fields(e,start,size))
        assert [x[0] for x in fields] == list(sites)
        mask = set()
        refs = []
        for off,k,d,name,sym,n in fields:
            label,endpoint = sites[off]
            x,y = r.entry.dest(a,start,off),r.entry.dest(b,va,off)
            refs.append((off,x,y))
            mask.update(range(off,off+4))
            print(off,k,hex(x),hex(y),label,hex(endpoint),end=" ")
            if label in ("literal","location"):
                assert k == 2 and sym+d+4 == x and y == endpoint
                if label == "literal":
                    assert e.read(x,17) == t.read(y,17) == b"capacity overflow"
                    print(t.read(y,17))
                else:
                    assert r.location(e,x) == r.location(t,y)
                    print(r.location(t,y))
            else:
                assert k == 9 and d == -4 and label in name
                assert e.relative(x) == sym and t.relative(y) == endpoint
                assert compiled.setdefault(endpoint,(sym,n)) == (sym,n)
                print(hex(sym),n,f[endpoint]["end"]-endpoint)
        def matches(left,right):
            return (all(left[i] == right[i] for i in range(size) if i not in mask)
                    and all(r.entry.dest(left,start,i) == x and r.entry.dest(right,va,i) == y
                            for i,x,y in refs))
        assert matches(a,b)
        for i in range(size):
            def flip(data):
                return data[:i]+bytes([data[i]^1])+data[i+1:]
            assert not matches(flip(a),b) and not matches(a,flip(b))
        diff = [i for i in range(size) if a[i] != b[i]]
        print("raw",size-len(diff),"unmasked",size-len(mask),"diff",diff,"rejected",2*size)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(dir=r.root/"work") as tmp:
        edges.pair(r.build(Path(tmp)/"one"),r.build(Path(tmp)/"two"),check=inspect)
