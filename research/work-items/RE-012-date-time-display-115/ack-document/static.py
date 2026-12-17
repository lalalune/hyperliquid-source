"""Trace the document reader between the tracker loader and array decoder."""
from pathlib import Path
import runpy
import re

support = runpy.run_path(str(Path(__file__).resolve().parents[1]/"ack-record"/"replay.py"))
verify, image, references, rela = (support[k] for k in ("verify","image","references","rela"))
loader = verify(0x1503670,0x15039d5,"c43ebffe3cbcae7b4fe049decb6d1b80f4c2477850af60a9bc9a315052236de4",
                {0x150388b:0x1574d70,0x150389d:0x15038b7,0x15038a4:0x15041b0})
doc = verify(0x1574d70,0x1574f18,"08827e03312d09b40d976e14056ea1e7a3a30e63201629d94e321eb978cd8cb3",
             {0x1574dc5:0x1595f40,0x1574e54:0x1574e30,0x1574e8f:0x1575390,
              0x1574e9e:0x1574ecc,0x1574ec0:0x1574eb0,0x1574eef:0x158b9c0,0x1574f13:0x63f0a50})
drop = verify(0x158b9c0,0x158ba3c,"6e4f95cba3c7fb87919d5c592527ee77d5a4a62cef92224e8fe101f26f399fa8",{})
verify(0x1575390,0x15753f6,"2809aa30bb0889451ca725fd28083c61a5f72e7c714743cad5e34ec2d09ab9ac",{})
refs = dict(references(doc.values()))
assert all(refs[i]==0x64df4a0 for i in [0x1574e67,0x1574ea4,0x1574ede,0x1574f0a])
print(*re.findall(r"^00000000064df4a0 .*?R_X86_64_RELATIVE +635de30$",rela,re.M))
mask = doc[0x1574e18].operands[1].imm
assert [c for c in range(33) if mask>>c & 1]==[9,10,13,32]
assert doc[0x1574eb0].operands[1].imm==40
assert doc[0x1574e7f].operands[1].imm==22
