"""Exercise main's module_code with in-memory substitutions only."""
import json
from pathlib import Path
from hashlib import sha256
import catalogue
import capstone
from fde_extents import fde_extents

data = Path('artifacts/node/115/hl-node').read_bytes()
assert sha256(data).hexdigest() == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
fdes = {f['start']:f for f in fde_extents(data)[1]}
rows = json.loads(Path('research/catalogue/byte-coverage.json').read_bytes())['windows']
md = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
md.detail = True
for s in (0x2888ab0,0x445c3e0):
    frame = fdes[s]
    end = frame['end']
    w, = [w for w in rows if w['start']==s]
    assert w['end']==end==s+34 and w['relocation_qualified']
    body = data[s-4096:end-4096]
    assert sha256(body).hexdigest()==w['target_body_sha256']
    ins = list(md.disasm(body,s))
    print(w['id'],hex(frame['fde']),hex(s),hex(end))
    for i in ins:
        print(hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str or '-')
    assert [i.address-s for i in ins]==[0,4,6,12,14,16,17,24,29]
    assert ins[-1].address+ins[-1].size==end
    assert all(ins[k].mnemonic=='jne' and ins[k].operands[0].imm==s+17 for k in (1,3))
    assert ins[-1].operands[0].imm in fdes
    def measure(start,n):
        # Supply only the fields consumed by module_code. These are probes, not candidates.
        probe = dict(target='node115',component='action-wire',start=start,
                     bytes=n,relocation_qualified=True)
        code = catalogue.module_code(Path.cwd(),[{'id':'action-wire'}],{'windows':[probe]})
        return [(hex(a),b,m) for a,(b,m) in sorted(code['action-wire'].items()) if s-1<=a<end]
    for offset,n in [(0,34),(0,6),(6,28),(0,35),(-1,7),(6,29)]:
        try:
            result = measure(s+offset,n)
        except ValueError as exc:
            assert 'overlaps a registered window' in str(exc) and hex(s) in str(exc)
            result = str(exc)
        print(offset,n,result)
        if offset==0:
            assert result==[(hex(s),n,True)]
        elif offset==6 and n==28:
            assert result==[(hex(s),6,False),(hex(s+6),28,True)]
        else:
            assert isinstance(result,str)
