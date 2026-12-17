"""Verify both split-to-builder paths and the returned tracker descriptors."""
import hashlib
import json
import re
import subprocess
from pathlib import Path
import capstone as cs

binary = Path("artifacts/node/115/hl-node")
data = binary.read_bytes()
sha = lambda b: hashlib.sha256(b).hexdigest()
assert __debug__ and sha(data) == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
read = lambda opt: subprocess.check_output(["readelf",opt,binary],text=True)
text = next(l.split() for l in read("-WS").splitlines() if " .text " in l)
assert int(text[3],16)-int(text[4],16)==4096
frames = dict((int(a,16),int(b,16)) for a,b in re.findall(r"pc=(\w+)\.\.(\w+)",read("-wf")))
md=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_64)
out=[]
for caller,split,builder in [(0x5376540,0x4de4560,0x5b7e150),(0x5376f80,0x4de55d0,0x5b8e9b0)]:
    for a,n,checks in [
        (caller,0xa3b,{0x40:f"call {split:#x}",0x6f:"movupd xmmword ptr [rbp + 0x28], xmm1",0x74:"movupd xmmword ptr [rbp + 0x18], xmm0"}),
        (split,1276,{0x72:"call 0x4ca3b70",0xba:"call 0x57f2890",
                     0x181:"cmp rax, 0x1f",0x185:f"ja {split+0x294:#x}",
                     0x20a:f"call {builder:#x}",0x284:"mov qword ptr [r14 + 0x10], 0",
                     0x294:"cmp r13, 0x1f",0x298:f"ja {split+0x43b:#x}",
                     0x31d:f"call {builder:#x}",0x360:"mov qword ptr [rsp + 0x18], 0"}),
        (builder,646,{0x14:"mov r15, qword ptr [rsi + 0x40]",0x121:"movabs rbp, 0x8000000000000001",
                      0x136:"call 0x51e32b0",0x18a:"cmp rdx, rbp",0x18d:f"je {builder+0x1cb:#x}",
                      0x1bf:"inc r12",0x1c2:"add r13, 0x50",0x1e2:"mov qword ptr [rbx + 0x10], rax"})]:
        assert frames[a]==a+n
        raw=data[a-4096:a+n-4096]
        ops={i.address-a:i for i in md.disasm(raw,a)}
        anchors=[]
        for k,expected in checks.items():
            i=ops[k]
            assert i.mnemonic+" "+i.op_str==expected,(hex(i.address),i.op_str)
            bad=i.bytes[:]
            bad[-1]^=1
            other=next(md.disasm(bad,i.address),None)
            assert not other or other.mnemonic+" "+other.op_str!=expected
            anchors.append([hex(i.address),i.bytes.hex(),expected])
        out.append(dict(start=hex(a),size=n,sha256=sha(raw),anchors=anchors))
print(json.dumps(dict(target=sha(data),capstone=cs.__version__,bodies=out,
                      rejected=sum(len(b["anchors"]) for b in out)),indent=2))
