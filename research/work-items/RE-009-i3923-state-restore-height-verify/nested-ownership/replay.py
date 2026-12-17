from pathlib import Path
import hashlib
import subprocess as sp
import sys
import tempfile

sys.path.insert(0, "tools")
import re16_path_loader115 as elf

packet = Path(__file__).resolve().parent
data = elf.BINARY.read_bytes()
digest = hashlib.sha256(data).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print(digest, sys.version.split()[0], sp.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
image = elf.mat.Image(data)
import struct

rmp, other = elf.RMP_DECODE_ERR, elf.OTHER_DECODE_ERR
start = 0x4232440
for va, (_, end) in elf.mat.fde_rows(image, [start,rmp,other]).items():
    print("FDE", hex(va), hex(end))
    lines = sp.check_output(["objdump","-d","-w","-Mintel",f"--start-address={va}",
                             f"--stop-address={end}",elf.BINARY],text=True).split(">:")[-1]
    for line in lines.splitlines():
        if va == start or "4232440" in line or "422ec8" in line:
            print(line.rstrip())
print("slot",hex(image.word(0x64df4a0)))
assert image.word(0x64df4a0)==0x635de30

class Trace(elf.mat.TraceMachine):
    def step(self, va):
        # Extend the integer evaluator for the two observed register forms.
        if va in (0x4232492,0x42324dc):
            assert image.code(va,5).hex()=="f3480fbcc8"
            x=self.regs[0]
            self.regs[1]=(x & -x).bit_length()-1 if x else 64
            return va+5  # xor edx,edx overwrites flags
        if va in (0x423249c,0x42324a3,0x42324e6,0x42324ed):
            op=image.code(va,3)
            assert op.hex() in ("0f47d1","0f43d1")
            if self.cond(op[1]&15,va):
                self.regs[2]=self.regs[1]&0xffffffff
            return va+3
        return super().step(va)

class Resume(Exception):
    pass

def observe(m,row):
    kind,word,f,n,a,panic=row
    m.reset()
    events=[]
    m.add_region(8192,40,struct.pack("<4Q",min(kind,1),word,0,0))
    m.add_region(12288,24,struct.pack("<2Q",16384,20480))
    m.add_region(20480,24,struct.pack("<3Q",f,n,a))
    m.regs[7],m.regs[6]=4096,8192

    def free(cpu):
        events.append("free:%d:%d:%d"%(cpu.regs[7],cpu.regs[6],cpu.regs[2]))
        elf.clobber(cpu,0)

    def drop(cpu):
        events.append("drop:24576:%d"%cpu.regs[7])
        elf.clobber(cpu,99)

    def resume(cpu):
        assert cpu.regs[7]==99
        raise Resume()

    m.stubs={0x43034f0:lambda c:elf.clobber(c,55),0x635de30:free,24576:drop,0x63f0a50:resume}
    try:
        if panic:
            # Enter destructor landing pad after simulating a thrown callback.
            m.regs[7]=8200
            m.push(elf.mat.RETURN_MARK)
            pc=start
            for _ in range(32):
                if pc==0x4232483:
                    assert events
                    pc=0x42324ca
                    break
                pc=m.step(pc)
            else:
                raise AssertionError(row)
            for _ in range(32):
                pc=m.step(pc)
            raise AssertionError(row)
        m.run(other if kind==2 else rmp,limit=180)
        events.append("ok")
    except Resume:
        if kind==2:
            # Check outer cleanup separately in the caller on unwind.
            m.regs[14]=8192
            pc=0x422ec81
            while pc<0x422ec94:
                pc=m.step(pc)
        events.append("resume")
    return "|".join(events)

rows=[(kind,12288+tag,f,n,a,panic) for kind in range(3) for tag in range(4)
      for f in (0,24576) for n,a in [(0,8),(1,8),(8,8),(16,16),(32,32),(64,16),(1<<63,64)]
      for panic in range(2 if tag==1 and f else 1)]
inputs=[" ".join(map(str,row)) for row in rows]
machine=Trace(image)
expected=[observe(machine,row) for row in rows]
with tempfile.TemporaryDirectory() as tmp:
    for opt in ("0", "3"):
        exe = Path(tmp) / "probe"
        sp.run(["rustc", "+1.95.0", "--edition=2024", "-C", "opt-level=" + opt,
                packet / "probe.rs", "-o", exe], check=True)
        actual = sp.check_output([exe], input="\n".join(inputs), text=True).splitlines()
        assert actual == expected, next((r for r in zip(inputs, actual, expected) if r[1]!=r[2]), None)
        print("opt", opt, "matches", len(actual))
for row in zip(inputs, expected, actual):
    print(*row, sep=" | ")
for va,bit in [(0x423244f,1),(0x42324a2,32),(0x42324b0,8),(0x42324fa,8)]:
    mutant=Trace(image,{va:image.code(va,1)[0]^bit})
    delta=sum(observe(mutant,row)!=v for row,v in zip(rows,expected) if va!=0x423244f or not row[-1])
    assert delta
    print(hex(va),"bit flip differences",delta)
