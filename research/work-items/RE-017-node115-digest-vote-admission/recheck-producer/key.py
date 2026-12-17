"""Recheck iterator key through both append edges into pending and split."""
import hashlib
import re
import subprocess
from pathlib import Path
import capstone as cs

binary = Path("artifacts/node/115/hl-node")
data = binary.read_bytes()
sha = lambda b: hashlib.sha256(b).hexdigest()
assert __debug__ and sha(data) == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print(sha(data), cs.__version__)
read = lambda opt: subprocess.check_output(["readelf", opt, binary], text=True)
text = next(l.split() for l in read("-WS").splitlines() if " .text " in l)
assert int(text[3],16) - int(text[4],16) == 4096
frames = {int(a,16):int(b,16) for a,b in re.findall(r"pc=(\w+)\.\.(\w+)",read("-wf"))}
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
ops = {}
for a,b in [(0x5373e40,0x5374b63),(0x5afa3b0,0x5afa5cf)]:
    assert frames[a] == b
    body = data[a-4096:b-4096]
    instructions = list(md.disasm(body,a))
    assert sum(i.size for i in instructions) == b-a
    ops.update((i.address,i) for i in instructions)
    print(hex(a),hex(b),sha(body),len(instructions))

# RAX carries the iterator key pointer through both descriptor arms.
for va,i in ops.items():
    if 0x537401d <= va < 0x53740c3:
        assert i.mnemonic != "call"
        assert not {"rax","eax","ax","al","ah"}.intersection(map(i.reg_name,i.regs_access()[1]))
    if 0x53740ce <= va < 0x5374a31:
        for o in i.operands:
            if o.type == cs.CS_OP_MEM and i.reg_name(o.mem.base) == "rsp" and o.access & cs.CS_AC_WRITE:
                assert o.mem.disp >= 0x180 or o.mem.disp + o.size <= 0x178
checks = {
    0x5374018:"call 0x4e18e60",0x537401d:"test rax, rax",0x5374020:"je 0x5374a6c",
    0x53740c3:"mov rax, qword ptr [rax]",0x53740c6:"mov qword ptr [rsp + 0x178], rax",
    0x5374a31:"mov rcx, qword ptr [rsp + 0x178]",0x5374a39:"mov qword ptr [rsp + 0x10], rcx",
    0x5374a53:"jne 0x5373fa3",0x5374a67:"jmp 0x5373fa3",
    0x5373fa3:"mov rax, qword ptr [rsp + 0xb0]",0x5373fab:"imul rcx, rbx, 0x68",
    0x5373fcd:"movupd xmm0, xmmword ptr [rsp + 0x10]",
    0x5373ff7:"movupd xmmword ptr [rax + rcx], xmm0",
    0x5374a80:"movups xmm0, xmmword ptr [rsp + 0xa8]",0x5374a88:"movups xmmword ptr [rax], xmm0",
    0x5afa3c7:"lea rdi, [rsp + 0x60]",0x5afa3d4:"call 0x5373e40",
    0x5afa3de:"mov r12, qword ptr [rsp + 0x68]",0x5afa422:"add r12, 0x68",
    0x5afa435:"mov rax, qword ptr [r12 - 0x60]",0x5afa447:"je 0x5afa589",
    0x5afa44d:"mov r13, qword ptr [r12 - 0x68]",0x5afa4be:"mov rdx, r13",
    0x5afa4cb:"call 0x4dbe1e0",0x5afa4e1:"sub r13, 0xc350",
    0x5afa4ed:"cmovb r13, rax",0x5afa504:"mov rdx, r13",0x5afa50f:"call 0x5376f80",
}
for va,expected in checks.items():
    i = ops[va]
    fmt = lambda inst: inst.mnemonic+" "+inst.op_str if inst else ""
    assert fmt(i)==expected,(hex(va),fmt(i))
    bad = bytearray(i.bytes)
    bad[-1] ^= 1
    assert fmt(next(md.disasm(bad,va),None)) != expected
    print(hex(va),i.bytes.hex(),expected)
print("last-byte mutations rejected",len(checks))
