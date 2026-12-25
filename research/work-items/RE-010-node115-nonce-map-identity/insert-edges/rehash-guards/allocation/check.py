"""Static allocation path from nonce insert_unique through reserve_rehash."""
from pathlib import Path
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import guard
from guard import edges, r


def check(data, target):
    md = edges.cs.Cs(edges.cs.CS_ARCH_X86, edges.cs.CS_MODE_64)
    start, alloc, end, null, malloc, fill = (
        (0x3ee0ed0,0x3ee12d0,0x3ee1364,0x3ee14c9,0x64df480,0x64df750)
        if target else (0x2f160,0x2f55d,0x2f5e3,0x2f788,0xb8ff8,0xb92e8))
    code = []
    for lo,hi in [(start+250,start+303),(alloc,end)]:
        block = list(md.disasm(data[lo-start:hi-start],lo))
        assert block[-1].address + block[-1].size == hi
        code.extend(block)
    off, length, size, mask, cap, temp = (
        ("rsi","rdx","rbp","rbp","r13","8") if target else
        ("rbp","rcx","rdi","rcx","rdx","0x50"))
    want = [
        "movabs rax, 0x8000000000000001", f"lea {off}, [r13*8 + 0xf]",
        f"and {off}, 0xfffffffffffffff0", f"lea {length}, [r13 + 0x10]",
        f"mov {size}, {off}", f"add {size}, {length}", "setb cl",
        "add rax, -0x11", f"cmp {size}, rax", "seta al", "or al, cl", f"je {hex(alloc)}"]
    if target:
        want += ["mov qword ptr [rsp + 0x50], rsi", "mov qword ptr [rsp + 8], rdx",
                 "mov dword ptr [rsp + 0x14], r8d", "mov rdi, rbp"]
    else:
        want += ["mov dword ptr [rsp + 8], r8d", "mov qword ptr [rsp + 0x10], rdi"]
    want += [malloc, "test rax, rax", f"je {hex(null)}", "mov r12, rax"]
    c = "rcx" if target else "rdx"
    capacity = [f"lea {mask}, [r13 - 1]", "mov rax, r13", "shr rax, 3",
                f"mov {c}, r13", f"and {c}, 0xfffffffffffffff8", f"sub {c}, rax",
                "cmp r13, 9", f"cmovb {c}, {mask}"]
    if target:
        want += capacity + ["mov r13, rcx", "add r12, qword ptr [rsp + 0x50]"]
    else:
        want += ["add r12, rbp"]
    want += ["mov rdi, r12","mov esi, 0xff",
             "mov rdx, qword ptr [rsp + 8]" if target else "lea rdx, [r13 + 0x10]", fill]
    if not target:
        want += capacity
    want += ["lea rax, [rbx + 0x20]", "mov qword ptr [rsp + 0x18], rax",
             "mov qword ptr [rsp + 0x20], 8", "mov qword ptr [rsp + 0x28], 0x10",
             "mov qword ptr [rsp + 0x30], r12", f"mov qword ptr [rsp + 0x38], {mask}",
             f"mov qword ptr [rsp + {temp}], {cap}", f"mov qword ptr [rsp + 0x40], {cap}",
             "mov qword ptr [rsp + 0x48], 0"]
    for x,w in zip(code,want,strict=True):
        if isinstance(w,int):
            assert x.bytes[:2] == b"\xff\x15" and x.size == 6
            assert r.entry.dest(data,start,x.address+2-start) == w
        else:
            assert x.mnemonic+" "+x.op_str == w,(hex(x.address),x.op_str,w)
    return code


def inspect(e,t,f):
    s,a,v,b = guard.reserve(e,t,f)
    assert s == 0x2f160
    for data,start,target in [(a,s,False),(b,v,True)]:
        code = check(data,target)
        for x in code:
            print(hex(x.address),x.bytes.hex(),x.mnemonic,x.op_str)
        for x in code:
            bad = bytearray(data)
            bad[x.address-start+x.size-1] ^= 1
            try:
                check(bytes(bad),target)
            except (AssertionError, ValueError):
                continue
            raise AssertionError(hex(x.address))
        print("last-byte mutations rejected",len(code))
    fields = [row for row in r.fields(e,s,len(a)) if 0x2f55d <= s+row[0] < 0x2f5e3]
    print(fields)
    assert fields == [(0x409,9,-4,"_rjem_malloc",0x6c230,178),(0x42a,9,-4,"memset",0,0)]
    assert e.relative(0xb8ff8) == 0x6c230 and t.relative(0x64df480) == 0x6355830
    assert f[0x6355830]["end"] == 0x63558f2
    print("malloc FDE",hex(0x6355830),hex(f[0x6355830]["end"]))
    for power in range(2,61):
        bkt = 1<<power
        total = 9*bkt+16
        assert ((8*bkt+15)&-16)+bkt+16 == total
        assert (total <= (1<<63)-16) == (power <= 59)
        if power in (2,3,4,59,60):
            print("B offset fill size carry",bkt,bkt*8,bkt+16,total,total>>64)


def compare(tmp, builds):
    edges.pair(*builds,inspect)
    for binary,slot in [(Path(tmp)/"one/out/release/nonce_lookup",0xb92e8),
                        (r.root/"artifacts/node/115/hl-node",0x64df750)]:
        lines = subprocess.check_output(["readelf","-Wr",binary],text=True).splitlines()
        [line] = [l for l in lines if l.startswith(f"{slot:016x} ")]
        assert line.split()[2:] == ["R_X86_64_GLOB_DAT","0000000000000000",
                                     "memset@GLIBC_2.2.5","+","0"]
        print(line)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(dir=r.root/"work") as tmp:
        compare(tmp,[r.build(Path(tmp)/n) for n in ("one","two")])
