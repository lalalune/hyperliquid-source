import subprocess,sys,re,difflib
obj,frag,a,e=sys.argv[1],sys.argv[2],int(sys.argv[3],16),int(sys.argv[4],16)
NODE='artifacts/node/115/hl-node'
def norm(out):
  r=[]
  for l in out.splitlines():
    m=re.match(r'\s+[0-9a-f]+:\s+(.*)',l)
    if m:
      t=re.sub(r'<[^>]*>','',m.group(1)); t=re.sub(r'#.*','',t); t=re.sub(r'0x[0-9a-f]{5,}','A',t); t=re.sub(r'^((j[a-z]+|call)\s+)[0-9a-f]+',r'\1A',t); t=re.sub(r'\[rip\+0x0\]','[rip+A]',t)
      r.append(t.strip())
  return r
syms=[l.split()[-1] for l in subprocess.run(['nm','--defined-only',obj],capture_output=True,text=True).stdout.splitlines() if frag in l]
syms=[s for s in syms if re.search(frag,s)]
assert len(syms)==1,syms
mine=norm(subprocess.run(['objdump','-d','--no-show-raw-insn','-M','intel','--disassemble='+syms[0],obj],capture_output=True,text=True).stdout)
tgt=norm(subprocess.run(['objdump','-d','--no-show-raw-insn','-M','intel','--start-address='+hex(a),'--stop-address='+hex(e),NODE],capture_output=True,text=True).stdout)
print('%.3f mine %d insns, target %d'%(difflib.SequenceMatcher(None,tgt,mine,autojunk=False).ratio(),len(mine),len(tgt)))
if len(sys.argv)>5:
  for l in difflib.unified_diff(tgt,mine,lineterm='',n=1): print(l)
