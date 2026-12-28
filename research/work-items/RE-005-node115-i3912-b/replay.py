"""Static #115 clone edge checks. Run at repository root with Python 3."""
import hashlib
import json
import re
import struct
import subprocess as sp
from pathlib import Path

import capstone as cs
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("assertions required")
packet = Path(__file__).resolve().parent
out = Path("work/i3912-b")
out.mkdir(parents=True, exist_ok=True)
node = Path("artifacts/node/115/hl-node")
digest = hashlib.sha256(node.read_bytes()).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("target", digest)
with node.open("rb") as stream:
    elf = ELFFile(stream)
    text = elf.get_section_by_name(".text")
    base, code = text["sh_addr"], text.data()
    data = elf.get_section_by_name(".rodata")
    ro, table = data["sh_addr"], bytearray(data.data())
fde = {}
for line in Path("work/index/node-115-fde.tsv").read_text(encoding="utf-8").splitlines()[1:]:
    a, b, n, section, *_ = line.split()
    if section == ".text":
        fde[int(a,16)] = int(b,16) - int(a,16)
action, hip, order = 0x5b3ea20, 0x5b58140, 0x5b4aa60
sizes = {action:4898, hip:6219, order:555, 0x523d570:69, 0x5237560:1619,
         0x5842570:1210, 0x5963880:254, 0x141e750:104}
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
ins = {}
for a, length in sizes.items():
    assert fde[a] == length
    body = list(md.disasm(code[a-base:a-base+length], a))
    assert sum(i.size for i in body) == length
    ins.update((i.address,i) for i in body)
    print(f"FDE {a:#x}..{a+length:#x} {length} bytes")

# Bind the exact callee to the previously built object, without masking the
# incoming call or confusing it with a shorter OrderAction implementation.
prior = packet.parent / "RE-001-i3912-payload-clones"
record = next(r for r in json.loads((prior/"records.json").read_text(encoding="utf-8"))["records"]
              if r["start"] == order)
src = (prior/"bodies.bin").read_bytes()[record["source_offset"]:][:555]
assert hashlib.sha256(src).hexdigest() == record["source_body_sha256"]
assert "OrderAction" in record["symbol"]
mask = {r["offset"]+k for r in record["relocations"] for k in range(4)}
diff = {k for k,x in enumerate(src) if code[order-base+k] != x}
assert len(src) == 555 and len(mask) == 32 and diff <= mask
print("prior OrderAction raw", 555-len(diff), "/555 equal outside", sorted(mask)[::4])

sp.run(["rustc","+1.95.0","-O","--emit=asm,link","--out-dir",out,packet/"layout.rs"],check=True)
layout = sp.check_output([out/"layout"],text=True).strip()
size, dex, op, user, place, width, stride = map(int,layout.split())
print("Rust Star size dex op user place order_size row_size",layout)
asm = (out/"layout.s").read_text(encoding="utf-8").split("\nroute:\n")[1]
# Read the generated native enum match, including actual table destinations.
route = " ".join(asm.split(".Lfunc_end")[0].split())
assert ("movabsq $-9223372036854775808, %rcx movq (%rdi), %rax leaq 7(%rcx), %rdx "
        "cmpq %rdx, %rax jne ") in route
assert "movq %rax, %rsi xorq %rcx, %rsi testq %rax, %rax movl $5, %edx cmovsq %rsi, %rdx movl $1, %eax" in route
labels = re.findall(r"\.long\s+(\.LBB\d+_\d+)-\.LJTI",asm.split(".rodata.route")[1])[:7]
blocks = [route.split(label+": ")[1].split("retq")[0].strip() for label in labels]
test = "xorl %eax, %eax cmpq %rcx, 8(%rdi) setne %al addq"
assert test+" $7, %rax retq" in route
assert blocks == [""]*3 + ["movl $2, %eax",test+" $3, %rax"] + ["movq %rdx, %rax"]*2
print("Rust route", *labels, "oracle=high+7 secondary=high")

relocs = sp.check_output(["readelf","-rW",node],text=True)
assert re.search(r"064df710\s+\S+\s+R_X86_64_RELATIVE\s+141e750\b",relocs)
assert re.search(r"064df508\s+\S+\s+R_X86_64_GLOB_DAT\s+0+ memcpy@",relocs)

def seq(pc, *expected):
    for pattern in expected:
        i = ins[pc]
        actual = i.mnemonic+" "+i.op_str
        assert actual == pattern, (hex(pc),actual,pattern)
        pc += i.size
    return pc

def rip(pc):
    i = ins[pc]
    assert i.reg_name(i.operands[-1].mem.base) == "rip"
    return pc+i.size+i.disp

def entry(t,j):
    return t+struct.unpack_from("<i",table,t-ro+4*j)[0]

def call(pc, target):
    i = ins[pc]
    assert i.mnemonic == "call" and i.operands[0].imm == target, (hex(pc),i.op_str,hex(target))
    assert target in sizes

def dispatch():
    seq(0x5b3ea2d,"mov rax, qword ptr [rsi]","sub rax, 0x86","mov ecx, 0x14",
        "cmovae rcx, rax","mov rbx, rdi")
    seq(0x5b3ea49,"movsxd rcx, dword ptr [rax + rcx*4]","add rcx, rax","jmp rcx")
    outer = rip(0x5b3ea42)
    direct, nested = [entry(outer,j) for j in (14,68)]
    call(seq(direct,"add rsi, 8","mov rdi, rsp"),order)
    call(seq(nested,"add rsi, 8","mov r14, rsp","mov rdi, r14"),hip)
    seq(0x5b3fc74,"lea rdi, [rbx + 8]","mov edx, 0xa0","mov rsi, r14")
    assert rip(0x5b3fc80) == 0x64df508
    seq(0x5b3fc86,"mov qword ptr [rbx], 0xca")
    seq(0x5b3ef39,"mov qword ptr [rbx], 0x94")
    seq(0x5b58151,"mov r14, rsi","mov rbx, rdi","movzx eax, byte ptr [rsi]")
    seq(0x5b58161,"movsxd rax, dword ptr [rcx + rax*4]","add rax, rcx","jmp rax")
    star = entry(rip(0x5b5815a),17)
    seq(star,f"mov r15, qword ptr [r14 + {8+dex+16:#x}]","test r15, r15","je 0x5b58c67",
        f"mov r13, qword ptr [r14 + {8+dex+8:#x}]")
    assert rip(0x5b58822) == 0x64df508
    seq(0x5b58828,"jmp 0x5b58c6d")
    assert seq(0x5b58c67,"mov r12d, 1") == 0x5b58c6d
    assert op == place == 0 and size == dex+24
    seq(0x5b58c6d,"lea rsi, [r14 + 8]","movabs r13, 0x8000000000000000",
        "mov rax, qword ptr [rsi]","lea rcx, [r13 + 7]","cmp rax, rcx","jne 0x5b58cad",
        "cmp qword ptr [r14 + 0x10], r13","jne 0x5b58e91")
    call(seq(0x5b58c91,"add r14, 0x18","lea rdi, [rsp + 0xa0]","mov rsi, r14"),0x523d570)
    call(0x523d58a,0x5237560)
    call(seq(0x5b58e91,"add r14, 0x10","lea rdi, [rsp + 0x10]","mov rsi, r14"),0x5842570)
    seq(0x5842581,"mov r15, qword ptr [rsi + 0x18]","mov rax, r15","shl rax, 4","lea r14, [rax + rax*2]")
    seq(0x5b58ee1,"add r13, 7","jmp 0x5b59647")
    seq(0x5b58cad,"mov rcx, rax","xor rcx, r13","test rax, rax","mov eax, 5","cmovs rax, rcx")
    seq(0x5b58cc6,"movsxd rax, dword ptr [rcx + rax*4]","add rax, rcx","jmp rax")
    arms = [entry(rip(0x5b58cbf),j) for j in range(7)]
    assert arms[:3] == [0x5b58ccf]*3
    seq(arms[3],"mov rax, qword ptr [r14 + 0x18]")
    seq(0x5b594a4,"mov ecx, 8","mov r8d, 0x10")
    call(0x5b594b4,0x5963880)
    seq(arms[4],"cmp qword ptr [r14 + 0x10], r13","jne 0x5b59550","mov rax, r13","jmp 0x5b595bc")
    seq(0x5b59562,"mov ecx, 4","mov r8d, 4")
    call(0x5b59572,0x5963880)
    call(seq(arms[5],"lea rdi, [rsp + 0x10]"),order)
    seq(0x5b59524,"jmp 0x5b595d4")
    seq(arms[6],"mov eax, dword ptr [r14 + 0x38]")
    seq(0x5b5953b,"lea rsi, [r14 + 0x10]","lea rdi, [rsp + 0x18]")
    assert rip(0x5b59544) == 0x64df710
    seq(0x5b4aa6e,"mov rbp, qword ptr [rsi + 0x10]",f"imul r15, rbp, {stride:#x}")
    seq(0x5b4abfd,"mov qword ptr [r14], rbp","mov qword ptr [r14 + 8], rbx",
        "mov qword ptr [r14 + 0x10], rbp","movlps qword ptr [r14 + 0x50], xmm0")
    return direct,nested,star,arms

direct,nested,star,arms = dispatch()
print("Action 14,68 and Hip3 17",hex(direct),hex(nested),hex(star))
print("proxy entries",*[hex(a) for a in arms])

# Propagate byte origins through the straight-line result moves. Labels denote
# storage positions, including padding. No assumption that padding is initialized.
def origins(pc, end, scratch, nested):
    mem = {"rsp":{scratch+k:("order",k) for k in range(width)},
           "rbx":{}, "r14":{k:("user",k) for k in range(20)}}
    reg = {"r15":[("len",k) for k in range(8)], "r12":[("ptr",k) for k in range(8)]}
    while pc < end:
        i = ins[pc]
        assert i.mnemonic in ("mov","movaps","movups")
        dst,src = i.operands
        assert dst.size == src.size
        def loc(o):
            assert o.type == cs.CS_OP_MEM and not o.mem.index
            return mem[i.reg_name(o.mem.base)], range(o.mem.disp,o.mem.disp+o.size)
        if src.type == cs.CS_OP_REG:
            value = reg[i.reg_name(src.reg)]
        else:
            buf, span = loc(src)
            value = [buf[k] for k in span]
        if dst.type == cs.CS_OP_REG:
            reg[i.reg_name(dst.reg)] = value
        else:
            buf,span = loc(dst)
            buf.update(zip(span,value,strict=True))
        pc += i.size
    result = mem["rbx"]
    expected = [("order",k) for k in range(width)]
    if nested:
        assert user == width
        expected += [("user",k) for k in range(20)]
        for pos,tag in enumerate(("len","ptr","len")):
            assert [result[8+dex+8*pos+k] for k in range(8)] == [(tag,k) for k in range(8)]
    assert pc == end and [result[8+k] for k in range(len(expected))] == expected
    print(f"moves through {end:#x} order=+8..+{8+width:#x}" + (" user=+0x60..+0x74 dex=len/ptr/len" if nested else ""))

origins(0x5b3ef04,0x5b3ef39,0,False)
seq(0x5b595d4,f"add r14, {8+user:#x}")
origins(0x5b595d8,0x5b596bf,16,True)
seq(0x5b596bf,"mov byte ptr [rbx], 0x11")
for pc in (0x5b3eeff,0x5b3fc6f,0x5b5951f,0x5b58ca0,0x523d58a,0x5b58e9d,
           0x5b594b4,0x5b59572,0x5b59544):
    i = ins[pc]
    print(f"{pc:#x} {i.bytes.hex()} {i.mnemonic} {i.op_str}")
print("GOT 0x64df710 -> 0x141e750, 0x64df508 -> memcpy")

def reject(label):
    try:
        dispatch()
    except AssertionError as exc:
        print("rejected",label,exc)
    else:
        raise RuntimeError("control accepted: "+label)

site = 0x5b5951f
original = ins[site]
redirected = original.bytes[:1]+struct.pack("<i",0x51f7d30-site-5)
ins[site] = next(md.disasm(redirected,site))
reject("rel32 to 519-byte sibling")
ins[site] = original
slot = rip(0x5b58cbf)-ro+20
saved = table[slot:slot+4]
table[slot:slot+4] = table[slot-4:slot]
reject("proxy order redirected to CancelAll")
table[slot:slot+4] = saved
dispatch()
print("restored PASS")
