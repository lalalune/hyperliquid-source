"""#115 custom conversion. Reuse the preceding packet's ELF and object checks."""
import sys
from pathlib import Path
folder=Path(__file__).resolve().parent
sys.dont_write_bytecode=True
sys.path.insert(0,str(folder.parent/"raw-syntax"))
from replay import decode,show,b,src,target,check_output,run,compare,sha

ins={}
for start,end in [(0x16b4830,0x16b50f2),(0x1742270,0x1742403),(0x5c53f00,0x5c54718)]:
    for a,i in decode(start,end).items():
        ins[a]=i
        if start!=0x16b4830 or 0x16b4ada<=a<0x16b4b00:
            show(i)
def rip(a): return a+ins[a].size+ins[a].disp
def imm(a): return ins[a].operands[-1].imm
assert imm(0x16b4aef)==0x1742270
row,=(r for r in check_output(["readelf","-rW",target],text=True).splitlines() if r.startswith(f"{rip(0x174233a):016x} "))
print(row)
assert "RELATIVE" in row and row.endswith("5c53f00")
line=rip(0x5c53f1c)
delimiters=b[line:line+imm(0x5c53f28)],imm(0x5c54248).to_bytes(8,"little")
print(hex(line),delimiters)
assert delimiters==(b" at line ",b" column ")
assert imm(0x5c54202)==imm(0x5c54358)==10
for a in (0x5c5446d,0x5c54598):
    assert ins[a].mnemonic=="jo" and imm(a)==0x5c5425c
assert imm(0x5c543aa)==0x5c5425c
assert imm(0x5c542ae)==0 and imm(0x5c542cb)==40
assert [ins[a].disp-32 for a in (0x5c542b7,0x5c542bc,0x5c542c1,0x5c542c6)]==[8,16,24,32]
source=src/"raw_custom.rs"
print(source,sha(source.read_bytes()))
for result in run(folder):
    assert result==b"custom 15320 buffered 4355\n"
compare(source,"raw_custom6Custom13from_rendered",0x5c53f00,0x5c54718)
