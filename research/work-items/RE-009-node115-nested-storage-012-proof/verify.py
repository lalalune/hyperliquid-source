"""Static #115 EvmTxLookup positive-fixint map paths. Run from checkout root."""
import hashlib
import platform
import struct

import capstone
import elftools
from elftools.elf.elffile import ELFFile

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
# .eh_frame record VA, expected exclusive end
FDE = {
    0x2698760: (0x112ba84, 0x2698b16),
    0x1a17fb0: (0x109a7fc, 0x1a194ec),
    0x4c214e0: (0xf10f98, 0x4c217be),
    0x348e980: (0xdd609c, 0x348ec9e),
    0x19ccaf0: (0xce12c0, 0x19cd101),
}
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True


def require(ok, why):
    if not ok:
        raise ValueError(why)


def extract(stream):
    elf = ELFFile(stream)
    eh = elf.get_section_by_name(".eh_frame")
    code = elf.get_section_by_name(".text")
    bodies = {}
    for start, (record, end) in FDE.items():
        # Both CIEs use DW_EH_PE_pcrel | DW_EH_PE_sdata4.
        stream.seek(eh["sh_offset"] + record - eh["sh_addr"])
        size, back, delta, span = struct.unpack("<IIiI", stream.read(16))
        cie = record + 4 - back
        require(cie in (0xca6ed8, 0x103d604) and size >= 12, "FDE header")
        require(record + 8 + delta == start and start + span == end, "FDE range")
        stream.seek(code["sh_offset"] + start - code["sh_addr"])
        bodies[start] = stream.read(span)
        print(f"FDE {record:#x} [{start:#x},{end:#x}) {hashlib.sha256(bodies[start]).hexdigest()}")
    rel = elf.get_section_by_name(".rela.dyn")
    slots = {}
    for addr, info, addend in struct.iter_unpack("<QQq", rel.data()):
        if addr in (0x64e3658, 0x64e2580):
            require(info == 8 and addr not in slots, "RELATIVE")
            slots[addr] = addend
    require(slots == {0x64e3658: 0x4c214e0, 0x64e2580: 0x348e980}, "slots")
    return bodies, slots


def check(bodies, slots):
    ins = {}
    for start, body in bodies.items():
        for i in md.disasm(body, start):
            ins[i.address] = i
        require(i.address + i.size == start + len(body), "partial decode")

    def op(pc):
        i = ins[pc]
        return (i.mnemonic + i.op_str).replace(" ", "").replace("ptr", "")

    def expect(pc, spec):
        for want in spec.split():
            require(op(pc) == want.replace(":", ""), f"{pc:#x} expected {want}, got {op(pc)}")
            pc += ins[pc].size

    def slot(pc, prefix, dest):
        i = ins[pc]
        addr = pc + i.size + i.disp
        require(op(pc).startswith(prefix + "qword[rip+") and slots.get(addr) == dest,
                f"bad slot at {pc:#x}")

    # Follow only the listed taken conditional edges. All other conditional
    # edges fall through. No calls are executed or treated as decoded callees.
    def path(pc, stop, *taken):
        pending = set(taken)
        seen = set()
        while pc != stop:
            require(pc in ins and pc not in seen, f"path at {pc:#x}")
            seen.add(pc)
            i = ins[pc]
            require(i.mnemonic != "ret", "early return")
            if i.mnemonic == "jmp" or pc in pending:
                require(i.group(capstone.CS_GRP_JUMP) and i.operands[0].type == capstone.CS_OP_IMM,
                        f"branch {pc:#x}")
                pending.discard(pc)
                pc = i.operands[0].imm
            else:
                pc += i.size
        require(not pending, "unreached edge")

    expect(0x26988f3, """mov:byte[rsp+0x20],1 mov:word[rsp+0x22],0x20
        lea:rdi,[rsp+0x58] mov:rsi,rsp xor:edx,edx call:0x1a17fb0
        cmp:byte[rsp+0x58],9 jne:0x26989a0 movups:xmm0,xmmword[rsp+0x60]
        movaps:xmmword[rsp+0x90],xmm0""")
    expect(0x269892f, "movaps:xmm0,xmmword[rsp+0x90] mov:eax,1 jmp:0x2698984")
    expect(0x2698984, "mov:qword[rbx],rax movups:xmmword[rbx+8],xmm0")
    expect(0x1a17fc1, "mov:rbx,rdi")
    path(0x1a17fb0, 0x1a18125, 0x1a17ff4)
    expect(0x1a1800a, "cmp:al,0x90 jae:0x1a18017 and:al,0xf mov:edi,eax jmp:0x1a180ac")
    expect(0x1a180d6, "lea:rbp,[rsp+0x40]")
    slot(0x1a180db, "movr15,", 0x4c214e0)
    expect(0x1a180e2, "mov:qword[rsp+0x88],0 mov:qword[rsp+0x80],0 jmp:0x1a18125")
    path(0x1a18125, 0x1a181d5)
    expect(0x1a1814a, """movzx:ecx,byte[rdx] inc:rdx mov:qword[rsi+0x10],rdx
        mov:qword[rsi+0x18],rax test:cl,cl js:0x1a18160 xor:edx,edx jmp:0x1a181b1""")
    expect(0x1a181b1, """movzx:edx,dl movzx:ecx,cl mov:rdi,rbp mov:r12,rsi call:r15
        movzx:eax,byte[rsp+0x40] cmp:al,9 jne:0x1a189d4 movzx:eax,byte[rsp+0x41]
        mov:rsi,r12 test:al,al je:0x1a18861 movzx:eax,al cmp:eax,1 jne:0x1a180fc""")
    path(0x4c214e0, 0x4c21698, 0x4c214ef)
    expect(0x4c214e0, "push:rbx movzx:r8d,dl lea:eax,[r8-0xc0] cmp:eax,0x20 ja:0x4c21538")
    expect(0x4c21538, """test:r8d,r8d jne:0x4c21553 cmp:cl,1 sete:al mov:dl,2 sub:dl,al
        xor:eax,eax test:cl,cl movzx:ecx,dl jmp:0x4c2168b""")
    expect(0x4c2168b, "cmove:ecx,eax mov:byte[rdi+1],cl mov:byte[rdi],9 mov:rax,rdi pop:rbx ret")
    path(0x1a181d5, 0x1a18116, 0x1a181e3)
    expect(0x1a180fc, "mov:rdi,rsp mov:r12,rsi mov:edx,1 call:0x19ccaf0 cmp:byte[rsp],9 jne:0x1a18f1d")

    # Positive fixint values share one decoder but occupy distinct locals.
    expect(0x1a188a7, "test:al,al js:0x1a188af xor:ecx,ecx jmp:0x1a1892e")
    expect(0x1a1822f, "test:al,al js:0x1a182c9 xor:ecx,ecx jmp:0x1a188dd")
    expect(0x348e985, "movzx:r8d,dl lea:eax,[r8-0xc0] cmp:eax,0x20 ja:0x348e9e0")
    expect(0x348e9e0, "test:r8d,r8d je:0x348ea86")
    path(0x348e980, 0x348ebf9, 0x348e993, 0x348e9e3)
    expect(0x348ea86, "movzx:eax,cl mov:qword[rdi+8],rax jmp:0x348ebee")
    expect(0x348ebee, "mov:byte[rdi],9")
    for key, guard, duplicate, call, value, flag in (
        (0, 0x1a18861, 0x1a19384, 0x1a1893a, 0xa0, 0x88),
        (1, 0x1a181e9, 0x1a1936a, 0x1a188e9, 0x90, 0x80),
    ):
        path(0x1a181d5, guard, *([0x1a181d7] if key == 0 else []))
        expect(guard, f"cmp:qword[rsp+{flag:#x}],1 je{duplicate:#x}")
        path(guard, call)
        expect(call - 12, "movzx:edx,cl movzx:ecx,al mov:rdi,rsp mov:r12,rsi")
        slot(call, "call", 0x348e980)
        expect(call + 6, f"""movzx:eax,byte[rsp] mov:rsi,qword[rsp+8] cmp:al,9 jne:0x1a18f91
            mov:qword[rsp+{value:#x}],rsi mov:eax,1 mov:qword[rsp+{flag:#x}],rax jmp:0x1a18116""")
    path(0x1a18116, 0x1a18125)
    path(0x1a18116, 0x1a18d7c, 0x1a1811f, 0x1a18dfb)
    expect(0x1a18116, "inc:r14d cmp:r13d,r14d mov:rsi,r12 je:0x1a18ddd")
    expect(0x1a18ddd, """test:byte[rsp+0x88],1 je:0x1a1923d test:byte[rsp+0x80],1
        mov:r15,qword[rsp+0xa0] jne:0x1a18ed1""")
    expect(0x1a18ed1, """mov:rax,qword[rsp+0x90] mov:qword[rsp+0xb0],r15
        mov:qword[rsp+0xb8],rax mov:byte[rsp+0xa8],9""")
    expect(0x1a18f08, "movups:xmm0,xmmword[rsp+0xa8] movups:xmm1,xmmword[rsp+0xb8] jmp:0x1a19352")
    expect(0x1a19352, "movups:xmmword[rbx+0x10],xmm1 movups:xmmword[rbx],xmm0 jmp:0x1a18d68")


with open("artifacts/node/115/hl-node", "rb") as stream:
    require(hashlib.file_digest(stream, "sha256").hexdigest() == SHA, "target")
    stream.seek(0)
    print("RE-009 #3910 node #115", SHA, "Python", platform.python_version(),
          "capstone", capstone.__version__, "pyelftools", elftools.__version__)
    bodies, slots = extract(stream)
check(bodies, slots)
print("2698909 -> 1a17fb0 | 1a181bd -> [64e3658] -> 4c214e0")
print("0 -> 1a1893a -> [64e2580] -> 348e980 -> stack+a0 -> result+8")
print("1 -> 1a188e9 -> [64e2580] -> 348e980 -> stack+90 -> result+10 (hex)")
print("2..127 -> 1a18107 -> 19ccaf0")
for base, site, old, new in [(0x4c214e0, 0x4c2153f, 1, 0),
                             (0x1a17fb0, 0x1a18edd, 0xb0, 0xb8)]:
    buf = bytearray(bodies[base])
    require(buf[site - base] == old, "control preimage")
    buf[site - base] = new
    try:
        check({**bodies, base: bytes(buf)}, slots)
    except ValueError as err:
        require("expected" in str(err), "unexpected rejection")
        print(f"rejected {site:#x} {old:#x}->{new:#x}: {err}")
    else:
        raise RuntimeError("accepted corruption")
