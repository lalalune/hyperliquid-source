"""Normalized instruction diff of a #115 range and a probe range (call/jump targets and rip offsets masked).

compare.py TSTART TEND PROBE_BINARY PSTART PSIZE   (all hex)
"""
import subprocess,sys,re,difflib
def dis(binary,s,e):
    out=subprocess.run(["objdump","-d","--no-show-raw-insn","-M","intel","--start-address="+hex(s),"--stop-address="+hex(e),binary],capture_output=True,text=True).stdout
    r=[]
    for l in out.splitlines():
        m=re.match(r"\s*([0-9a-f]+):\s+(.*)",l)
        if not m: continue
        t=m.group(2).split("#")[0].strip()
        t=re.sub(r"<[^>]*>","",t)
        t=re.sub(r"\b[0-9a-f]+\b(?=\s*$)","A",t) if t.startswith(("call","j")) else t
        t=re.sub(r"rip[+-]0x[0-9a-f]+","rip+X",t)
        r.append(t)
    return r
ts,te=int(sys.argv[1],16),int(sys.argv[2],16)
pb,ps=sys.argv[3],int(sys.argv[4],16); pe=ps+int(sys.argv[5],16)
a=dis(str(__import__("pathlib").Path(__file__).resolve().parents[3] / "artifacts/node/115/hl-node"),ts,te); b=dis(pb,ps,pe)
sm=difflib.SequenceMatcher(None,a,b,autojunk=False)
print("target",len(a),"probe",len(b),"ratio %.4f"%sm.ratio())
for op,i1,i2,j1,j2 in sm.get_opcodes():
    if op!="equal":
        print(op, i1, a[i1:i2][:8], "||", b[j1:j2][:8])
