"""Instruction-level diff of rebuilt.bin against the #115 FDE (needs capstone and pyelftools; evidence aid only)."""
import sys,capstone,re
from pathlib import Path
from elftools.elf.elffile import ELFFile
def get(path,a,n):
    e=ELFFile(open(path,'rb'))
    for s in e.iter_sections():
        if s['sh_type']=='SHT_PROGBITS' and s['sh_addr']<=a<s['sh_addr']+s['sh_size']:
            o=a-s['sh_addr']; return s.data()[o:o+n]
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
def norm(c,b):
    out=[]
    for i in md.disasm(c,b):
        s=i.op_str
        s=re.sub(r'rip [-+] 0x[0-9a-f]+','rip+R',s)
        if i.mnemonic[0]=='j' or i.mnemonic=='call':
            if s.startswith('0x'):
                t=int(s,16); s='L%x'%(t-b) if b<=t<b+len(c) else 'F'
        out.append(i.mnemonic+' '+s)
    return out
HERE=Path(__file__).resolve().parent
t,n=0x2e32e60,1133
import json,struct
code=bytearray((HERE/"rebuilt.bin").read_bytes())
for f in json.loads((HERE/"records.json").read_text())["records"][0]["relocations"]:
    struct.pack_into("<i",code,f["offset"],int(f["expected_destination"],16)-(t+f["offset"]+4))
A=norm(bytes(code),t); B=norm(get(str(HERE.parents[2]/"artifacts/node/115/hl-node"),t,n),t)
import difflib
d=[l for l in difflib.unified_diff(A,B,lineterm='',n=1)]
print(len(A),len(B),'difflines',len(d)); print(chr(10).join(d[:400]))
