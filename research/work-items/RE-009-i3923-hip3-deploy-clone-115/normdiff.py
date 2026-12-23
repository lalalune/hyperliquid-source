"""normdiff.py OBJGLOB SYMBOL_SUBSTRING SIZE NODE_VA NODE_SIZE [LINES]: normalized instruction diff of one built function against node #115."""
import sys,glob,re,difflib
from pathlib import Path as _P
ROOT=_P(__file__).resolve().parents[3]
sys.path.insert(0,str(ROOT/"research/work-items/RE-009-i3923-hyperliquidity-ensure-orders-115"))
import verify
from pathlib import Path
from capstone import *
md=Cs(CS_ARCH_X86,CS_MODE_64); md.syntax=CS_OPT_SYNTAX_INTEL
g,sub,size,va,tsize=sys.argv[1],sys.argv[2],int(sys.argv[3]),int(sys.argv[4],16),int(sys.argv[5])
def norm(b):
  return [re.sub(r'rip [-+] N','rip',re.sub(r'0x[0-9a-f]{3,}','N',i.mnemonic+' '+i.op_str)) for i in md.disasm(b,0)]
import os
os.chdir(ROOT)
T=verify.Target()
for p in sorted(glob.glob(g)):
  for n,b,r in verify.functions(Path(p)):
    if sub in n and len(b)==size:
      a=norm(b); t=norm(T.at(va,tsize)[1])
      d=[l for l in difflib.unified_diff(a,t,lineterm='',n=1)]
      print(len(a),len(t),'difflines',sum(1 for l in d if l[:1] in '+-'))
      print('\n'.join(d[:int(sys.argv[6]) if len(sys.argv)>6 else 80]))
      raise SystemExit
print('notfound')
