import sys,os,pickle,difflib,capstone
sys.path.insert(0,'research/work-items/RE-001-node115-foundation-p07-dupkey-rmp-nonceset')
from near import tb
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
b=pickle.load(open(sys.argv[1],'rb')); a=int(sys.argv[2],16); n=int(sys.argv[3]); L=int(sys.argv[4]); pat=sys.argv[5] if len(sys.argv)>5 else ''
cs=[e for e in b if e[2]==L and pat in e[0]]
tm=[i.mnemonic for i in md.disasm(tb(a,n),0)]
x=max(cs,key=lambda e: difflib.SequenceMatcher(None,tm,e[4],autojunk=False).ratio())
print('#',x[0][:200],x[1])
def ins(bb,base):
  return ['%s %s'%(i.mnemonic,i.op_str if not i.op_str.startswith('0x') and 'rip' not in i.op_str else '') for i in md.disasm(bb,base)]
t=ins(tb(a,n),0); h=ins(x[3],0)
for l in difflib.unified_diff(t,h,'t','h',n=1,lineterm=''): print(l)
