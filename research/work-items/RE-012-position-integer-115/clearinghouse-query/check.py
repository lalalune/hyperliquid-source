"""RE-012 clearinghouseState selector through account and grouped position output."""
from pathlib import Path
from hashlib import sha256
from contextlib import redirect_stdout
import io,sys,runpy,json
sys.dont_write_bytecode=True
here=Path(__file__).resolve().parent
with redirect_stdout(io.StringIO()) as log:
    old=runpy.run_path(str(here.parent/'initial-account/check.py'))
assert (here.parent/'initial-account/offline.log').read_text(encoding="utf-8").startswith(log.getvalue())
print(*log.getvalue().splitlines()[:5],sep='\n')
from check import src,elf,records,node,run
ext=[(0x297bb50,0x297bcaf),(0x446af70,0x446b06e)]
records(ext+[(0x2b91f90,0x2b92582)],[(0x64e6a68,0x446af70),(0x64df4a0,0x635de30)],
        ext+[(0x2b92084,0x2b920a5)])
print(next(l for l in run(['readelf','-rW',node]).decode().splitlines() if l.startswith('00000000064df9f8 ') and 'bcmp@' in l))
for a,b in ext:
    print(json.dumps(dict(start=hex(a),end=hex(b),target_sha256=sha256(elf[a-4096:b-4096]).hexdigest())))
for va in (0x2a46fa1,0x2a47368,0x297bbf5):
    raw=elf[va-4096:va-4096+5]
    dest=va+5+int.from_bytes(raw[1:],'little',signed=True)
    assert raw[0]==232 and dest==(0x2b91f90 if va==0x297bbf5 else 0x297bb50)
    print(hex(va),raw.hex(),hex(dest))
inputs,answers=[],[]
for i in range(0,len(old['inputs']),3):
    fields=old['inputs'][i].split()
    if not fields[12].startswith('00'):continue
    hit,_,miss=old['answers'][i:i+3]
    for mode,expected in enumerate([hit,hit,miss,'Missing','Length(101)','EmptyRoot',hit,'Missing','Other','Missing',miss]):
        inputs.append(' '.join([str(mode),*fields[1:]])+'\n')
        answers.append(expected)
deps=old['deps']
deps.update(initial_account=src/'initial_account.rs',node115_info_request_value=Path('src/node115-info-request-value/src/lib.rs'))
old['verify'](here,src/'clearinghouse_query.rs',deps,inputs,answers,[
    ('> 100','>= 100'),('if dex.len()','if dex.chars().count()'),
    ('houses.first()', 'houses.last()'),('.find(|h|','.rev().find(|h|'),
    ('h.name == Some(*dex)','h.name.is_some_and(|s| s.starts_with(*dex))'),
    ('*user,','[0;20],'),('descriptor: &[0; 16]','descriptor: &[1; 16]')])
