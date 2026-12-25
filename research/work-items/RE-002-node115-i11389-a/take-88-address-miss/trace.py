"""RE-002 #11389. Follow the address miss through IndexMap and total_volume."""
import json
from pathlib import Path
import runpy
import struct
import subprocess
import tempfile

here = Path(__file__).resolve().parent
h = runpy.run_path(str(here.parent/'sort-scratch-88/check.py'))
body = h['inputs']()
elf = Path('artifacts/node/115/hl-node').read_bytes()
outer = 0x2f10640
ins = {i.address:i for i in h['md'].disasm(body(outer,1127),outer)}
for a,i in ins.items():
    if (a in (0x2f10661,0x2f1076b,0x2f10774,0x2f1072a,0x2f10742,0x2f1068d)
        or 0x2f107e5<=a<0x2f1081d or 0x2f1085b<=a<0x2f10898):
        print(hex(a),i.bytes.hex(),i.mnemonic,i.op_str)
for a in (0x2f1076b,0x2f10774,0x2f10742,0x2f1068d):
    assert ins[a].op_str=='0x2f107e5'
assert ins[0x2f107f2].op_str=='0x2eeae10' and ins[0x2f107e5].op_str=='r15, 0xb0'
assert ins[0x2f107fa].op_str=='0x2f1085b'
assert ins[0x2f10810].mnemonic=='jbe' and ins[0x2f10810].op_str=='0x2f10876'
assert ins[0x2f10812].mnemonic=='inc' and ins[0x2f10812].op_str=='rbp'
assert all(ins[a].op_str=='0x2f10a13' for a in (0x2f10818,0x2f10871,0x2f10893))
slot, total = 0x64e8bb8,0x3c1ec40
assert ins[0x2f107ff].disp+0x2f10805==slot
lines = subprocess.check_output(['readelf','-Wr','artifacts/node/115/hl-node'],text=True)
binding, = [l.split() for l in lines.splitlines() if l.startswith(f'{slot:016x} ')]
print(binding)
assert binding[2:] == ['R_X86_64_RELATIVE', '3c1ec40']

def compare(va,raw,rels):
    if outer <= va < outer+1127:
        assert va in ins and va+len(raw) in ins
        target = b"".join(i.bytes for a,i in ins.items() if va<=a<va+len(raw))
        assert len(target)==len(raw)
        print("instruction span",hex(va),hex(va+len(raw)))
    else:
        target = body(va,len(raw))
    print('object',raw.hex(),'target',target.hex())
    out = bytearray(raw)
    for r in rels:
        print(r)
        p = r['offset']
        dest = int(r['dest'],16) if 'dest' in r else r['symbol_va']
        assert r['kind'] in (2,4,9) and r['addend']==-4
        assert raw[p:p+4]==bytes(4)
        struct.pack_into('<i',out,p,dest-4-va-p)
    assert out==target
    for r in rels:
        p=r['offset']
        assert out[:p]+raw[p:p+4]+out[p+4:]!=target
    for j in range(len(out)):
        out[j]^=1
        assert out!=target
        out[j]^=1
    print('raw equal',sum(a==b for a,b in zip(raw,target)),'placed and flips',len(out),'omissions',len(rels))

index = here.parents[1]/'RE-012-info-builder-keys-115'
record, = [x for x in json.loads((index/'census.json').read_text())['records'] if x['start']==0x2eeae10]
p = record['source_offset']
lookup = (index/'bodies.bin').read_bytes()[p:p+810]
assert h['sha'](lookup)==record['source_body_sha256']
compare(record['start'],lookup,record['relocations'])
fees = json.loads((here.parents[1]/'RE-004-node115-referral-total/records.json').read_text())
src = Path(fees['source']).read_bytes()
print('fees source',h['sha'](src))
assert h['sha'](src)==fees['source_sha256']
record = fees['records'][0]

def build(tmp):
    def run(cmd):
        print(cmd)
        return subprocess.check_output(cmd.split(),cwd=tmp,text=True)
    Path(tmp,'referral_total.rs').write_bytes(src)
    rust='rustc +1.95.0 --edition=2021 -O -Coverflow-checks=yes '
    run(rust+'--crate-type=rlib --emit=obj,link referral_total.rs')
    name, = h['extract'](Path(tmp,'referral_total.o'),'12total_volume').items()
    symbol,(raw,rels)=name
    assert symbol==record['symbol'] and h['sha'](raw)==record['source_body_sha256']
    assert rels==[{k:v for k,v in r.items() if k!='symbol_va'} for r in record['relocations']]
    code=(here/'miss.rs').read_text()
    Path(tmp,'miss.rs').write_text(code)
    flags=rust+'--extern referral_total=libreferral_total.rlib '
    run(flags+'--crate-type=lib --emit=obj miss.rs')
    obj=Path(tmp,'miss.o')
    probe,edges=h['extract'](obj,'^miss$')['miss']
    print('probe',probe.hex(),edges)
    print('objects',h['sha'](obj.read_bytes()),h['sha'](Path(tmp,'referral_total.o').read_bytes()))
    assert [(r['offset'],r['kind'],r['symbol'],r['addend']) for r in edges]==[
        (27,9,symbol,-4),(48,2,'.LCPI0_0',-4),(71,2,'.LCPI0_1',-4)]
    symbols=run('readelf -Ws miss.o')
    print([l for l in symbols.splitlines() if '.LCPI' in l])
    run('objcopy --dump-section .rodata.cst8=constants miss.o')
    data=Path(tmp,'constants').read_bytes()
    print('constants',data.hex())
    assert data==ins[0x2f1085b].bytes[2:]+elf[0x459498:0x4594a0]
    assert struct.unpack('<dd',data)==(10000.,100.)
    assert ins[0x2f10883].disp+0x2f1088b==0x459498
    compare(0x2f107ff,probe[25:37],[dict(edges[0],offset=2,symbol_va=slot)])
    compare(0x2f10876,probe[54:75],[dict(edges[2],offset=17,symbol_va=0x459498)])
    run(flags+'--test miss.rs')
    print(run('./miss --nocapture').split('finished in')[0].strip())
    Path(tmp,'miss.rs').write_text(code.replace('extern crate referral_total;', 'mod referral_total;'))
    run(rust+'--crate-type=lib --emit=obj miss.rs')
    other,=h['extract'](obj,'12total_volume').values()
    print('module control',len(other[0]),h['sha'](other[0]))
    assert len(other[0])==423
    return raw,probe,data

with tempfile.TemporaryDirectory() as a, tempfile.TemporaryDirectory() as b:
    result=build(a)
    assert result==build(b)
    compare(total,result[0],record['relocations'])
