"""Normalized instruction diff of a probe function against node 115 0x5a35480 (2,760 B). Usage: cmp_native.py BIN START_HEX SIZE. Run from the repository root."""
import sys,subprocess,re,difflib
def dis(binp,start,size):
    out=subprocess.run(['objdump','-d','--no-show-raw-insn','-M','intel','--start-address=%d'%start,'--stop-address=%d'%(start+size),binp],capture_output=True,text=True).stdout
    ins=[]
    for l in out.splitlines():
        m=re.match(r'\s+[0-9a-f]+:\s+(.*)',l)
        if m:
            s=m.group(1).split('<')[0].split('#')[0].strip()
            s=re.sub(r'0x[0-9a-f]+','N',s)
            ins.append(s)
    return ins
a=dis('artifacts/node/115/hl-node',0x5a35480,2760)
b=dis(sys.argv[1],int(sys.argv[2],16),int(sys.argv[3]))
sm=difflib.SequenceMatcher(None,a,b,autojunk=False)
print('ins',len(a),len(b),'equal',sum(x.size for x in sm.get_matching_blocks()))
for op,i1,i2,j1,j2 in sm.get_opcodes():
    if op!='equal': print(op,i1,a[i1:i2][:6],b[j1:j2][:6])
