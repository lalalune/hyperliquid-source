import sys,runpy,re,glob,difflib,capstone
from pathlib import Path
c=runpy.run_path('research/work-items/RE-002-i11389-revm-lazy-opcodes/census.py',run_name='x')
img=c['Image']()
pat=sys.argv[2]; a=int(sys.argv[3],16)
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
norm=lambda b:[i.mnemonic+' '+re.sub(r'0x[0-9a-f]{3,}','X',i.op_str) for i in md.disasm(bytes(b),0)]
for path in sorted(glob.glob(sys.argv[1]+'/*.o')):
    for sym,body,rel in c['functions'](Path(path).read_bytes()):
        if re.search(pat,sym):
            T=norm(img.read(a,img.fdes[a])); B=norm(body)
            for l in difflib.unified_diff(T,B,'node','mine',lineterm='',n=1): print(l)
            sys.exit()
