"""Stage the existing MIT typed-reader probe with two distinct quantity types."""
from pathlib import Path
import subprocess
import sys

p=Path('research/work-items/RE-010-i3925-vaults-ntl-json/build.sh')
s=p.read_text(encoding="utf-8")
kind=sys.argv[1]
name, priv, macro, first, second={
  'size':('Sz','SzPriv','unsigned','269de40|4217050','269d730|4216900'),
  'signed':('Ntli','NtliPriv','signed','25df3b0|46a7a50','25e1640|46a9b40'),
  'ntl':('Ntl','NtlPriv','unsigned','25decf0|46a6d80','25e0210|46a8910'),
}[kind]
# The existing shell harness stages two locked Rust models in a fresh work tree.
# Replace its two groups of Read<u64, VA> placeholders with distinct newtypes.
s=s.replace('25decf0|46a6d80',first).replace('25e0210|46a8910',second)
s=s.replace('UsdcNtl','OtherNAME').replace('NtlPriv','PRIVATE').replace('Ntl',name).replace('PRIVATE',priv).replace('OtherNAME','Other'+name)
s=s.replace(' = 7',' -ge 1').replace('!(ntl,','!('+name.lower()+',')
if macro=='signed':
 s=s.replace('3,39p','3,72p').replace('unsigned_qty!(ntli,','signed_qty!(ntli,').replace('"u64",','"i64",')
 s=s.replace('    # Retain', '''    sed -i 's/fn visit_seq</#[inline(never)] fn visit_seq</g' "$p"
    # Retain''')
subprocess.run(['bash','-s','--',sys.argv[2]],input=s,text=True,check=True)
