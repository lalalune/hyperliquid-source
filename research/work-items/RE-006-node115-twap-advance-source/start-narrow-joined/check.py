"""Compare the two actual sections and resolve the local PLT32 edge."""
from pathlib import Path
import json
import runpy
import subprocess
import sys

root = Path(__file__).resolve().parent.parent
w = Path(sys.argv[1])
obj = w/'a.o'
c = runpy.run_path(str(root/'start-tracker/check.py'))['c']
digest = c['digest']
print('object', digest(obj.read_bytes()))
a, = json.loads((root/'start-stores/narrow.json').read_text(encoding="utf-8"))
b = json.loads((root/'narrow-writer/candidate.json').read_text(encoding="utf-8"))
assert a['target_sha256'] == b['target_sha256'] == digest(c['data'])


def dump(*args):
    return subprocess.check_output(['objdump', *args, obj], text=True)


print(dump('--version').splitlines()[0])
sym, = [s.split() for s in dump('-t').splitlines() if ' F ' in s and '8describe' in s]
print(sym)
assert sym[1:3] == ['l', 'F'] and int(sym[0],16) == 0 and int(sym[4],16) == 1095
out = []
for ref, section, name, prior in [
        (a, '.text.start', 'start', bytes.fromhex((root/'start-stores/narrow.hex').read_text(encoding="utf-8"))),
        (b, sym[3], 'describe', bytes.fromhex(b['compiler_hex']))]:
    va, n = ref['start'], ref['size']
    target = c['get'](va,n)
    assert digest(target) == ref['target_body_sha256']
    for i in c['decode'](va,n):
        print(hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str or '-')
    subprocess.run(['objcopy','-O','binary','-j',section,obj,w/'text'],check=True)
    raw = (w/'text').read_bytes()
    assert raw == prior and len(raw) == ref.get("source_size",n)
    print(dump('-drw','-Mintel','-j',section).split('Disassembly')[1].rstrip())
    rel = []
    for line in dump('-r','-j',section).split('OFFSET')[1].splitlines()[1:]:
        if line.strip():
            off, kind, expression = line.split()
            rel.append(dict(offset=int(off,16),kind=kind,expression=expression))
    expected = ref.get('references',ref.get('relocations'))
    for r,p in zip(rel,expected,strict=True):
        assert r['offset']==p.get('offset',p.get('source_offset')) and r['kind']==p['kind']
        if name=='start':
            assert p['role'] in r['expression']
    equal = sum(x==y for x,y in zip(target,raw)) if len(raw)==n else None
    assert equal == (626 if name=='start' else None)
    out.append(dict(component='orderbook',dependency=None,label='TWAP narrow joined '+name,
                    target_sha256=digest(c['data']),start=va,end=va+n,size=n,
                    target_body_sha256=digest(target),source_sha256=digest((w/'joined.rs').read_bytes()),
                    source_size=len(raw),section=section,offset=0,compiler_hex=raw.hex(),
                    compiler_body_sha256=digest(raw),raw_equal=False,raw_equal_positions=equal,
                    relocations=rel))
    if name=='start':
        assert rel[0]==dict(offset=339,kind='R_X86_64_PLT32',expression=sym[3]+'-0x0000000000000004')
        assert raw[338:343]==bytes.fromhex('e800000000')
        call = target[338:343]
        fields = {r['offset']+k for r in rel for k in range(4)}
        assert len(fields)==40
        assert all(x==y for k,(x,y) in enumerate(zip(raw,target)) if k not in fields)
        out[-1]['non_relocation_differences']=[]
        out[-1]['relocation_width']=4


def matches(code, destination, addend):
    # P points to the displacement. CPU advances to P+4.
    return code[0]==0xe8 and int.from_bytes(code[1:],'little',signed=True)==destination+addend-(a['start']+339)


assert matches(call,b['start'],-4)
for k in range(40):
    bad=bytearray(call)
    bad[k//8]^=1<<(k%8)
    assert not matches(bad,b['start'],-4)
assert not matches(call,0x5182640,-4) and not matches(call,b['start'],0)
out[0]['resolved_edge']=dict(site=a['start']+338,destination=b['start'],addend=-4,code=call.hex())
(w/'bodies.json').write_text(json.dumps(out,indent=2)+'\n', encoding="utf-8")
print('0x5a109c2',call.hex(),'->',hex(b['start']),'40 bit flips, wrong layout and wrong addend rejected')
for row in out:
    print(row['label'],row['raw_equal_positions'],row['size'],len(row['relocations']))
