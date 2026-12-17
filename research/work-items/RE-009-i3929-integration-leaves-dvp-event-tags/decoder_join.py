"""MIT. Fresh static check of checkpoint event-field dispatch/publication."""
import hashlib,json,struct,sys
from pathlib import Path
import capstone
P=Path(__file__).resolve().parent;ROOT=P.parents[2]
sys.path.insert(0,str(ROOT/'tools'))
from freeze_snapshot_115 import read_va,rip_target
from elf_index import unwind_index
from fde_extents import eh_frame_records

def verify():
    b=(ROOT/'artifacts/node/115/hl-node').read_bytes()
    assert hashlib.sha256(b).hexdigest()=='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
    s,h=unwind_index(b);_,fs=eh_frame_records(b,s);indexed={(f['start'],f['fde']) for f in h}
    fs=[f for f in fs if (f['start'],f['fde']) in indexed]
    md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64);md.detail=True
    ranges=[(0x1808530,0x180874c),(0x17b2160,0x17b2384),
       (0x1b18fe3,0x1b18fe6),(0x1b195de,0x1b19602),(0x1b1965d,0x1b19672),
       (0x1b19136,0x1b19158),(0x1b1926b,0x1b19297),
       (0x1b19db2,0x1b19dbc),(0x1b19fa6,0x1b1a00c),
       (0x1b46d62,0x1b46d84),(0x1b1a243,0x1b1a24b),(0x1b1a8db,0x1b1a91e)]
    rows=[];text=[]
    for a,z in ranges:
        f=next(f for f in fs if f['start']<=a<z<=f['end']);raw=read_va(b,a,z-a)
        ins=list(md.disasm(raw,a));assert sum(i.size for i in ins)==len(raw)
        rows.append(dict(start=hex(a),end=hex(z),fde=[hex(f['start']),hex(f['end'])],bytes=raw.hex()))
        text.extend(f'{i.address:x}: {i.bytes.hex()} {i.mnemonic} {i.op_str}'.rstrip() for i in ins)
        if a in [0x1808530,0x17b2160]:
            starts={i.address for i in ins}
            for i in ins:
                if i.mnemonic.startswith('j') and i.op_str.startswith('0x'):assert int(i.op_str,16) in starts
    def table(a,n):return [a+x for x in struct.unpack('<'+'i'*n,read_va(b,a,n*4))]
    lengths=table(0x4ab39c,12);short=table(0x4ab3cc,19);fields=table(0x56cdd4,6);variants=table(0x49be04,6)
    assert lengths[0]==0x180854b and lengths[9]==0x1808691
    assert short[ord('e')-ord('b')]==0x1808731
    assert read_va(b,0x1808731,9)==bytes.fromhex('b002884701c60709c3')
    # The long alias is checked byte-by-byte; recover the actual compared bytes.
    compared=[]
    for i in md.disasm(read_va(b,0x1808691,0x45),0x1808691):
        if i.mnemonic=='cmp' and i.operands[0].type==capstone.CS_OP_MEM:
            compared.append((i.operands[0].mem.disp,i.operands[1].imm))
    assert compared==list(enumerate(b'event_type'))
    assert read_va(b,0x18086ca,2)==b'\xb0\x02'
    assert fields[2]==0x1b1926b
    calls={0x19c8d7f:0x1b463b0,0x19c9ae7:0x1b463b0,0x1b46d6f:0x1b18ec0,0x1b195e7:0x1808530,0x1b1927b:0x17b2160,0x17b229b:0x1a8b7e0,0x1a8bc8b:0x28641d0,0x1a8bcb6:0x2864d00}
    for a,z in calls.items():assert rip_target(b,a,b'\xe8',5)==z
    for n,a in enumerate(variants):assert read_va(b,a,5)==b'\x66\xc7\x03'+struct.pack('<H',9+(n<<8))
    assert read_va(b,0x1b18fe3,3)==bytes.fromhex('41b506')
    assert read_va(b,0x1b1926b,4)==bytes.fromhex('4180fd06')
    assert rip_target(b,0x1b1926f,b'\x0f\x85',6)==0x1b1a8db
    assert read_va(b,0x1b19284,6)==bytes.fromhex('440fb66c2401')
    assert read_va(b,0x1b46d7c,2)==b'\x3c\x06'
    assert rip_target(b,0x1b46d7e,b'\x0f\x84',6)==0x1b47888
    assert read_va(b,0x1b1a247,4)==bytes.fromhex('44886b38')
    assert rip_target(b,0x1b19db6,b'\x0f\x84',6)==0x1b19fa6
    assert read_va(b,0x5c8d25,1)==b'e'
    assert read_va(b,0x4325c5,15)==b'missing field `'
    assert read_va(b,0x43351b,17)==b'duplicate field `'
    # Previously established name host and visitors remain explicit dependencies.
    dependencies=[]
    for a in [0x1a8b7e0,0x28641d0,0x2864d00]:
        f=next(f for f in fs if f['start']==a)
        dependencies.append(dict(start=hex(a),end=hex(f['end']),sha256=hashlib.sha256(read_va(b,a,f['end']-a)).hexdigest()))
    rec=dict(target_sha256=hashlib.sha256(b).hexdigest(),windows=rows,tables={hex(a):read_va(b,a,n*4).hex() for a,n in [(0x4ab39c,12),(0x4ab3cc,19),(0x56cdd4,6),(0x49be04,6)]},
        calls={hex(a):hex(z) for a,z in calls.items()},name_decoder_dependencies=dependencies)
    rendered='\n'.join(text)+'\n'
    if '--capture' in sys.argv:
        (P/'decoder-native.json').write_text(json.dumps(rec,indent=2)+'\n');(P/'decoder-observations.txt').write_text(rendered)
    else:
        assert rec==json.loads((P/'decoder-native.json').read_text())
        assert rendered==(P/'decoder-observations.txt').read_text()
    print('PASS decoder: e/event_type -> field 2 -> 0x17b2160 -> result+1 -> payload+0x38; missing/duplicate guards; 6 variant results')
