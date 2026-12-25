"""RE-004 #3908. Decode three #115 tree paths and test synthetic batches."""
from pathlib import Path
import hashlib
import subprocess as sp
import tempfile
import capstone

p = Path(__file__).parent
target = Path("artifacts/node/115/hl-node")
b = target.read_bytes()
sha = hashlib.sha256(b).hexdigest()
assert sha == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-004 #115", sha, capstone.__version__, sp.check_output(["rustc","-V"],text=True).strip())
frames = sp.check_output(["readelf","-wf",target],text=True).splitlines()
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True

def cut(start,end):
    code = b[start-4096:end-4096]
    ins = list(md.disasm(code,start))
    assert sum(i.size for i in ins)==len(code)
    for i in ins:
        print(f"{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())
    return ins

for base,mode,dispatch,ring,guard,end,pop in [
    (0x2c71eb0,0x2c7367e,0x2c738de,0x2c73ab4,0x2c73ae5,0x2c73bd1,0x2dcfda0),
    (0x5486720,0x54880b5,0x5488313,0x54884e4,0x5488511,0x54885f3,0x4de3d10),
    (0x54897e0,0x548b1f9,0x548b453,0x548b624,0x548b651,0x548b733,0x4de3d10),
]:
    frame, = (s for s in frames if f"pc={base:016x}.." in s)
    print(frame)
    assert base < mode < dispatch < end <= int(frame.split("..")[1],16)
    setup = cut(mode,mode+48)
    special,fast,normal,low,high = (setup[j].operands[1].imm for j in (0,1,2,5,6))
    assert (special,fast,normal,low,high)==(2,2,30,3,38)
    path = cut(dispatch,end)
    tree = [i for i in path if i.address<ring]
    assert tree[-4].op_str=="rcx, 0x5c"
    assert tree[-5].op_str=="rcx, [rcx + rdi*4]"
    assert tree[-2].op_str==hex(guard) and tree[-2].mnemonic=="je"
    assert any("r10*8 + 0x90" in i.op_str for i in tree)
    assert any(i.op_str=="rdx, qword ptr [rdx + 0x90]" for i in tree)
    calls = [i for i in path if i.mnemonic=="call"]
    assert [i.operands[0].imm for i in calls if not i.disp]==[pop]
    assert {i.address+i.size+i.disp for i in calls if i.disp}=={0x64e0aa0,0x64e4ea8,0x64e64d8}
    assert any(i.op_str=="edi, dword ptr [rcx]" for i in path if i.address>=guard)

flags = b[0x46be3b+(-262143)%400]
assert flags==10
minimum = (1<<31)+8192+16+flags
cap = (1<<64)-1
expected = []
crossed = mixed = carries = wrong_date = 0
for mode in (0,1,2,3,255):
    threshold,count = (low,fast) if mode==special else (high,normal)
    for n in range(81):
        for scenario in range(4):
            tree = True
            pos = 0
            for _ in range(3):
                total = [0,7,0,cap][scenario]
                wrong_date += tree and pos < n-pos-1
                stop = pos + (count if n-pos>=threshold else 0)
                if tree and stop>pos and n-stop<32:
                    crossed += 1
                    mixed += n-pos>=32 and n-stop<31
                    tree = False
                events = 0
                for i in range(pos,stop):
                    total += [0,i+1,cap,i%2][scenario]
                    if total>cap:
                        events += 1
                        total = cap
                carries += events
                pos = stop
                front = minimum+pos*16 if pos<n else 0
                expected.append(f"{17 if total else 0} {total} 0 {events} {int(tree)} {n-pos} {front}")
assert min(mixed,wrong_date,carries)>0
with tempfile.TemporaryDirectory() as tmp:
    for opt in ("0","3"):
        exe = tmp+"/check"
        sp.run(["rustc","--edition=2024","-Copt-level="+opt,p/"check.rs","-o",exe],check=True)
        rows = sp.check_output([exe],text=True).splitlines()
        assert rows==expected
        print("opt",opt,"matched",len(rows),"transitions",crossed,"from >=32 with ring pops",mixed,
              "carries",carries,"first-key mutant refusals",wrong_date,"short-date control passed")
