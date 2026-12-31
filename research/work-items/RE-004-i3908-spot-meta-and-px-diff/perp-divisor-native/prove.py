"""RE-004. Static partition certificates for the two perpetual divisor FDEs."""
from pathlib import Path
import json
import sys
import tempfile
import subprocess as sp
import struct

import capstone as cs

here = Path(__file__).resolve().parent.relative_to(Path.cwd())
sys.path.insert(0, str(here.parent/"spot-divisor-native"))
import check
from check import elf

md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
limit = 1 << 64


def ladder(body, native):
    # Match whole basic blocks. Associate each lower partition with the
    # constant at its exit, following forward edges to the common join.
    end = 0x153 if native else 0x14c
    code = {i.address:i for i in md.disasm(body[1:end],1)}
    used = set()

    def block(pc, ops):
        values = []
        for spec in ops.split(";"):
            i = code[pc]
            used.add(pc)
            text = (i.mnemonic+" "+i.op_str).strip()
            if spec.endswith("#"):
                assert text.startswith(spec[:-1]) and i.operands[-1].type == cs.x86.X86_OP_IMM
                values.append(i.operands[-1].imm % limit)
            else:
                assert text == spec, (hex(pc),text,spec)
            pc += i.size
        return pc, values

    pc, result = 1, []
    for n in range(9):
        sh = 0
        reg = "rdx"
        if n >= 5:
            pc, (sh,) = block(pc,"mov rax, rdx;shr rax, #")
            reg = "rax"
        pc, (value,top,dst) = block(pc,f"mov ecx, #;cmp {reg}, #;"+("jbe #" if not native and n==0 else "jb #"))
        assert dst == end
        result.append(((top + (not native and n==0)) << sh,value))
    pc, (a,value,dst) = block(pc,"movabs rax, #;mov ecx, #;cmp rdx, rax;"+
                              ("jbe #" if native else "jb #"))
    assert dst == end
    result.append((a+native,value))
    for n in range(4):
        reg = "rcx" if n == 0 else "r8"
        inclusive = native and n < 1
        branch = ("jbe" if inclusive else "jb") if native else "jae"
        pc, (top,dst) = block(pc,f"movabs {reg}, #;cmp rdx, {reg};{branch} #")
        if not n:
            b = top
        fall, (value,) = block(dst if native else pc,"movabs rcx, #")
        if not native or n < 3:
            _, (fall,) = block(fall,"jmp #")
        assert fall == (end-3 if native else end)
        result.append((top+inclusive,value+native))
        if not native:
            pc = dst
    pc, (last,) = block(pc,"movabs r8, #;cmp rdx, r8;cmovb rcx, rax")
    if native:
        _, (pc,) = block(pc,"jmp #")
        pc, _ = block(pc,"inc rcx")
    assert pc == end and used == set(code)
    result.extend([(last,a+native),(limit,b+native)])
    assert result == [(min(limit,10**(5+i)),10**i) for i in range(16)]
    return result


def build(tmp, driver):
    flags = check.flags + ["--emit=obj,link", "run.rs"]
    print(*flags, "capstone", cs.__version__)
    (tmp/"perp.rs").write_bytes((here/"perp.rs").read_bytes())
    (tmp/"run.rs").write_text(driver)
    builds = []
    for _ in range(2):
        sp.run(flags, cwd=tmp, check=True)
        builds.append({f:elf.sha((tmp/f).read_bytes()) for f in ("perp.rs","run.rs","run.o","run")})
    assert builds[0] == builds[1]
    print("two builds",json.dumps(builds[0], sort_keys=True))
    return tmp/"run"


def compare(raw, target, v):
    assert len(raw)==497 and len(target)==507 and raw[0]==target[0]==0x50
    assert ladder(raw,False)==ladder(target,True)
    # The branch to each failure crosses the extra three-byte precision check.
    for a,b in [(0x14c,0x176),(0x177,0x17a),(0x17b,0x188),(0x194,0x1d6)]:
        delta = 7 if a<0x188 else 10
        assert raw[a:b]==target[a+delta:b+delta]
    for p,d in [(0x176,3),(0x17a,3),(0x1d6,-3)]:
        assert raw[p]+d==target[p+(7 if d>0 else 10)]
    def ops(b,start,end):
        return [(i.mnemonic,i.op_str) for i in md.disasm(b[start:end],start)]
    assert ops(raw,0x188,0x194)==[("mov","esi, eax"),("sub","esi, 6"),
                                  ("ja","0x1e4"),("mov","edx, 1")]
    assert ops(target,0x18f,0x19e)==[("cmp","eax, 7"),("jae","0x1ee"),
        ("mov","esi, eax"),("mov","edx, 1"),("sub","esi, 6")]
    for off,dest in zip(offsets,[0x64768a8,0x64df830,0x6478258,0x64df848]):
        width = 3 if off in (0x1da,0x1e7) else 2
        assert raw[off-width:off]==target[off+10-width:off+10]
        assert raw[off:off+4]==bytes(4)
        assert v+off+14+struct.unpack_from("<i",target,off+10)[0]==dest


offsets = [0x1da,0x1e0,0x1e7,0x1ed]


def validate(exe):
    obj = exe.with_suffix(".o").read_bytes()
    raw = elf.section(obj,".text.perp")
    rows = sp.check_output(["objdump","-r","-j.text.perp",exe.with_suffix(".o")],text=True)
    print(rows.replace(str(exe.with_suffix(".o").resolve()), "run.o"))
    assert [int(l.split()[0],16) for l in rows.splitlines() if "R_X86_64" in l]==offsets
    assert "unwrap_failed" in rows and "panic_const_sub_overflow" in rows
    print("compiler",raw.hex())
    print("partitions",ladder(raw,False))
    for loc,line in [(0x64768a8,163),(0x6478258,287)]:
        rec = elf.read(loc,24)
        size,l,c = struct.unpack_from("<QII",rec,8)
        print(hex(loc),rec.hex(),l,c)
        assert l==line and elf.read(elf.rel[loc],size).endswith(b"l1/src/perp_meta.rs")
    assert (elf.rel[0x64df830],elf.rel[0x64df848])==(0x1680c10,0x1681e40)
    for v,call in [(0x2891f50,0x2891ee3),(0x5a01110,0x5a00f53)]:
        data = elf.read(call,5)
        assert data[0]==232 and call+5+struct.unpack_from("<i",data,1)[0]==v
        target = elf.read(v,elf.ends[v]-v)
        print("xref",hex(call),data.hex(),"target",target.hex())
        compare(raw,target,v)
        print(json.dumps(dict(label="perp",dependency=None,target_sha256=elf.sha(elf.target),
            va=hex(v),size=len(target),body_sha256=elf.sha(target),source_length=len(raw),
            source_sha256=elf.sha(raw),offset=0,section=".text.perp",relocations=offsets,
            result="extent-mismatch"), sort_keys=True))
        for side,body in enumerate([raw,target]):
            survivors = []
            for i in range(len(body)):
                bad = bytearray(body)
                bad[i] ^= 1
                try:
                    compare(raw if side else bad,bad if side else target,v)
                except (AssertionError,KeyError,IndexError):
                    continue
                assert body[i:i+2]==bytes.fromhex("483d")
                survivors.append(i)
            assert survivors==[0x67,0x7f,0x97,0xaf]
            print("rejected low bit changes",side,len(body)-len(survivors),"ignored REX.B",survivors)


def cases():
    prices = [0,1,limit-1]+[10**i+j for i in range(5,20) for j in (-1,0,1)]
    for d in range(256):
        for px in prices:
            yield (7,2,d,70002,px), ("panic 54" if d>6 else str(min(10**(6-d),10**max(0,len(str(px))-5))))
    for asset in [0,9999,10000,limit-1]:
        pdi,i = divmod(asset,10000)
        yield (pdi,i,0,asset,limit-1),"1000000"
        yield (pdi+1,i,255,asset,0),"panic 53"
        if i:
            yield (pdi,i-1,255,asset,1),"panic 53"


if __name__=="__main__":
    with tempfile.TemporaryDirectory(dir="work") as td:
        exe = build(Path(td),(here/"run.rs").read_text())
        validate(exe)
        data = "".join(" ".join(map(str,row))+"\n" for row,_ in cases())
        out = sp.check_output([exe],text=True,input=data)
        for (row,want),got in zip(cases(),out.splitlines(),strict=True):
            assert want==got,(row,want,got)
        print("cases",len(out.splitlines()),out.count("panic"),elf.sha(data.encode()),elf.sha(out.encode()))
