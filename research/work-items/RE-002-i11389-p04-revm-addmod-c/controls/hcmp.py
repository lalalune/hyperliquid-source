import sys,runpy,re,glob,difflib,capstone
from pathlib import Path
c=runpy.run_path('research/work-items/RE-002-i11389-revm-lazy-opcodes/census.py',run_name='x')
img=c['Image']()
pat=sys.argv[2]; tg=[int(x,16) for x in sys.argv[3:]]
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
norm=lambda b:[i.mnemonic+' '+re.sub(r'0x[0-9a-f]{3,}','X',i.op_str) for i in md.disasm(bytes(b),0)]
seen=set()
for path in sorted(glob.glob(sys.argv[1]+"/*.rcgu.o")):
    if Path(path).read_bytes()[:4]!=b"\x7fELF": continue
    for sym,body,rel in c['functions'](Path(path).read_bytes()):
        if not re.search(pat,sym) or body in seen: continue
        seen.add(body); B=norm(body); out=[]
        for a in tg:
            T=norm(img.read(a,img.fdes[a]))
            sm=difflib.SequenceMatcher(None,T,B,autojunk=False)
            out.append('%x:%d/%d/%d'%(a,sum(x.size for x in sm.get_matching_blocks()),len(T),len(B)))
        print(len(body),sym[:90],' '.join(out))
