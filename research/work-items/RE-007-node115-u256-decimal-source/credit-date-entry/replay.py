"""RE-004 #3908. Signed date entry in two #115 helper families."""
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

def body(va):
    frame, = (s for s in frames if f"pc={va:016x}.." in s)
    print(frame)
    return cut(va,int(frame.split("..")[1],16))

def direct(code):
    return [i.operands[0].imm for i in code if i.mnemonic=="call" and not i.disp]

for entry,slot,search,insert,tree in [
    (0x2dbbe70,0x2423900,0x24c7e50,0x24baa70,0x26d95b0),
    (0x4dc7560,0x4da5440,0x57f5390,0x57ed290,0x51ec860),
]:
    for site in ([0x2c738ba] if entry==0x2dbbe70 else [0x54882ef,0x548b42f]):
        assert direct(cut(site,site+15))==[entry,slot]
    code=body(entry)
    assert direct(code)[2]==search
    def at(delta):
        return next(i for i in code if i.address==entry+delta)
    low=at(0x2d).operands[1].imm
    high=at(0x16b).operands[1].imm+1
    assert (low,high)==(32,64)
    assert [at(d).mnemonic for d in (0x2a,0x31,0x165,0x170,0x2d9,0x2dd)]==[
        'seto','setb','je','jbe','setl','setg']
    assert sum(i.mnemonic=='cmovg' for i in body(search))==2
    resolve=body(slot)
    assert direct(resolve)==[tree,insert]
    assert [i.op_str for i in resolve if i.mnemonic=="xor"]==['edx, edx','ecx, ecx','ecx, ecx']
    assert any(i.op_str=="qword ptr [rax + 8], rbx" for i in body(insert))
    body(tree)

# Valid dates straddling year zero. Generate chronological order by year,
# independent of the stored word's unsigned magnitude.
def key(y):
    return ((y<<13)|16|b[0x46be3b+y%400]) & 0xffffffff

cap=(1<<64)-1
inputs=[]
expected=[]
promote=demote=wrong_hit=wrong_order=0
for n in (0,1,2,3,30,31,32,33,62,63,64,65,96):
    for initial in (0,1):
        for y in sorted({-n-1,-n,0,1,n-2,n+1}):
            for flag,add in [(0,cap),(1,0),(255,1),(1,cap)]:
                data={2*i-n:cap-i for i in range(n)}
                args=[initial,key(y),flag,add]
                for year,value in data.items():
                    args.extend([key(year),value])
                inputs.append(" ".join(map(str,args)))
                was_tree=bool(initial)
                carry=False
                if flag:
                    if was_tree and n<low:
                        was_tree=False
                        demote+=1
                    if not was_tree and n>=high:
                        if y not in data:
                            was_tree=True
                            promote+=1
                        else:
                            wrong_hit+=1
                    wide=data.get(y,0)+add
                    data[y]=min(cap,wide)
                    carry=wide>cap
                pairs=[(key(k),data[k]) for k in sorted(data)]
                wrong_order+=pairs!=sorted(pairs)
                expected.append(f"{int(bool(flag))} {int(carry)} {int(was_tree)} {pairs}")
assert min(promote,demote,wrong_hit,wrong_order)>0
with tempfile.TemporaryDirectory() as tmp:
    for opt in ("0","3"):
        exe=tmp+"/check"
        sp.run(["rustc","--edition=2024","-Copt-level="+opt,p/"check.rs","-o",exe],check=True)
        rows=sp.check_output([exe],input="\n".join(inputs),text=True).splitlines()
        assert rows==expected
        print("opt",opt,"matched",len(rows),"promote",promote,"demote",demote,
              "promote-on-hit mutant",wrong_hit,"unsigned sort mutant",wrong_order)
