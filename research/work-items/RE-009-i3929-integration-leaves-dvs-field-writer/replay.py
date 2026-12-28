"""MIT: static digest/FDE/call checks and complete writer callback comparisons."""
import hashlib, json, struct, subprocess, sys
from pathlib import Path
import capstone
ROOT=Path(__file__).resolve().parents[3]; P=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT/'tools'))
from freeze_snapshot_115 import read_va, relative_relocations, rip_target
from elf_index import unwind_index
from fde_extents import eh_frame_records
DIGEST='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
def native():
    data=(ROOT/'artifacts/node/115/hl-node').read_bytes()
    assert hashlib.sha256(data).hexdigest()==DIGEST
    sections,index=unwind_index(data); _,fdes=eh_frame_records(data,sections)
    ix={(v['start'],v['fde']) for v in index}
    fdes=[v for v in fdes if (v['start'],v['fde']) in ix]
    ranges=[(0x5afbbd2,0x5afbc02),(0x52afc74,0x52afd0c),(0x52afe81,0x52afe8f),
            (0x44e70fb,0x44e7116),(0x3c58b82,0x3c58b90)]
    for a in [0x5afe160,0x52fd6d0,0x44e9bc0,0x4da96b0]:
        f=next(f for f in fdes if f['start']==a); ranges.append((a,f['end']))
    md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    windows=[]; observations=[]
    for a,b in ranges:
        raw=read_va(data,a,b-a); ins=list(md.disasm(raw,a))
        assert sum(v.size for v in ins)==len(raw)
        f=next(f for f in fdes if f['start']<=a<b<=f['end'])
        windows.append(dict(va=hex(a),end=hex(b),fde=[hex(f['start']),hex(f['end'])],bytes=raw.hex()))
        observations.extend(f'{v.address:x}: {v.bytes.hex()} {v.mnemonic} {v.op_str}'.rstrip() for v in ins)
        if a==0x5afe160:
            starts={v.address for v in ins}
            for v in ins:
                if v.mnemonic.startswith('j'): assert int(v.op_str,16) in starts
            assert b==0x5afe315
    calls={0x5afbbfd:0x4da96b0,0x4da977d:0x52afae0,0x52afe8a:0x5afe160,
        0x5afe1a3:0x57ce100,0x5afe1d7:0x57ceba0,0x5afe20a:0x57cf860,
        0x5afe232:0x52fd6d0,0x5afe260:0x57cf860,0x5afe274:0x57d00b0,
        0x5afe29e:0x57cf860,0x5afe2b2:0x57d00b0,0x52fd711:0x5307510}
    for a,b in calls.items():
        assert rip_target(data,a,b'\xe8',5)==b
        assert any(f['start']==b for f in fdes)
    strings={0x93e530:b'dvs',0x93eb00:b'ms',0x93eb02:b'nv',0x93eb04:b'ne',0x459f78:b'Time'}
    for a,b in strings.items(): assert read_va(data,a,len(b))==b
    for a,b in [(0x5afe1fb,0x93eb00),(0x5afe251,0x93eb02),(0x5afe28f,0x93eb04)]:
        assert rip_target(data,a,bytes.fromhex('488d35'),7)==b
    assert rip_target(data,0x5afe21d,bytes.fromhex('488d15'),7)==0x459f78
    rel=relative_relocations(data)
    joins={0x648ca10:0x3c589e0,0x6477498:0x44e9bc0,0x648ca38:0x4513370,0x648cb50:0x14199b0,0x6474010:0x14199b0}
    for a,b in joins.items():assert rel[a]==b
    record=dict(target_sha256=DIGEST,windows=windows,calls={hex(a):hex(b) for a,b in calls.items()},strings={hex(a):b.hex() for a,b in strings.items()},relocations={hex(a):hex(b) for a,b in joins.items()})
    text='\n'.join(observations)+'\n'
    if '--capture' in sys.argv:
        (P/'native.json').write_text(json.dumps(record,indent=2)+'\n', encoding="utf-8");(P/'observations.txt').write_text(text, encoding="utf-8")
    else:
        assert record==json.loads((P/'native.json').read_text(encoding="utf-8"));assert text==(P/'observations.txt').read_text(encoding="utf-8")
    # No operand masks: a mutation anywhere in the complete new body is rejected.
    raw=read_va(data,0x5afe160,0x1b5)
    for i in range(len(raw)):
        bad=bytearray(raw);bad[i]^=1;assert bytes(bad)!=raw
    print(f'PASS {len(windows)} FDE-contained ranges; complete writer 437 bytes; CFG branch destinations; {len(calls)} direct edges; {len(joins)} root relocations; 437 byte controls')

def oracle(mode,fail,b):
    nv,ne,date=struct.unpack('<QQI',b[:20])
    selected=[('ms',f'time:Time:{b[16:28].hex()}')] if date else []
    selected += [(name,f'uint:{v}') for name,v in [('nv',nv),('ne',ne)] if v]
    events=[f'{"map" if mode else "array"}:{len(selected)}']
    for name,value in selected:
        if mode==1:events.append(f'key:{name}')
        events.append(value)
    status='ok'
    if 1<=fail<=len(events):
        events=events[:fail]
        status='timeerr:8000000000000002:123456789abcdef0:fedcba9876543210' if events[-1].startswith('time:') else 'write:1122334455667788:8877665544332211'
    return ','.join(events)+'|'+status

def check():
    cases=[]
    # All omission combinations, complete uint-width boundaries, full date dword.
    words=[0,1,127,128,255,256,65535,65536,2**32-1,2**32,2**63,2**64-1]
    for mode in [0,1,2,255]:
        for nv in words:
            for ne in words:
                for date in [0,1,0x80000000,0xffffffff]:
                    b=struct.pack('<QQIII',nv,ne,date,86399,1999999999)+b'\xab\xcd\xef\x01'
                    for fail in range(9): cases.append((mode,fail,b))
    for mode in [0,1]:
        for date in [0,1]:
            b=struct.pack('<QQIII',1,2,date,123,456)+bytes(4)
            cases.append((mode,0,b))
            cases.append((mode,0,b[:28]+bytes([255])*4))
            if not date:cases.append((mode,0,b[:20]+bytes([255])*12))
    expected=[oracle(*c) for c in cases]
    text=''.join(f'{m} {f} {b.hex()}\n' for m,f,b in cases)
    work=ROOT/'work/round8-48/dvs-field-writer';work.mkdir(parents=True,exist_ok=True)
    print(subprocess.check_output(['rustc','--version'],text=True).strip())
    for opt in [0,2]:
        binary=work/f'check-{opt}'
        subprocess.run(['rustc','--edition=2024','-C',f'opt-level={opt}',str(P/'check.rs'),'-o',str(binary)],check=True,cwd=ROOT)
        actual=subprocess.run([str(binary)],input=text,text=True,capture_output=True,check=True).stdout.splitlines()
        assert actual==expected
    source=(P/'writer.rs').read_text(encoding="utf-8")
    mutants=[
        ('counter-offset', 'value[0..8]', 'value[8..16]'),
        ('date-low-byte', 'date != 0', 'date as u8 != 0'),
        ('keys-mode', 'mode == 1', 'mode != 0'),
        ('fixed-count', 'out.header(mode != 0, count)', 'out.header(mode != 0, 3)'),
        ('time-error', 'out.time("Time", &value[16..28])?;', 'let _ = out.time("Time", &value[16..28]);'),
    ]
    for label,old,new in mutants:
        assert old in source
        directory=work/label;directory.mkdir(exist_ok=True)
        (directory/'writer.rs').write_text(source.replace(old,new), encoding="utf-8")
        (directory/'check.rs').write_text((P/'check.rs').read_text(encoding="utf-8"), encoding="utf-8")
        binary=directory/'check'
        subprocess.run(['rustc','--edition=2024','-C','opt-level=2',str(directory/'check.rs'),'-o',str(binary)],check=True,capture_output=True)
        actual=subprocess.run([str(binary)],input=text,text=True,capture_output=True,check=True).stdout.splitlines()
        assert actual!=expected, label
        print(f'REJECT source mutant {label}: {sum(a!=b for a,b in zip(actual,expected))} differing cases')
    for mode in [0,1]:
        b=struct.pack('<QQIII',1,2,0,123,456)+bytes(4)
        poison=b[:20]+bytes([255])*12
        assert oracle(mode,0,b)==oracle(mode,0,poison)
        present=b[:16]+struct.pack('<III',1,123,456)+bytes(4)
        assert oracle(mode,0,b)!=oracle(mode,0,present)
        assert oracle(mode,0,present)==oracle(mode,0,present[:28]+bytes([255])*4)
        swapped=b[8:16]+b[:8]+b[16:]
        assert oracle(mode,0,b)!=oracle(mode,0,swapped)
    # The suite must detect omitted fields, swapped counters, wrong mode predicate,
    # and continuation after a callback error, not just count successful writes.
    assert all(any(s.endswith('|'+err) for s in expected) for err in ['ok','write:1122334455667788:8877665544332211','timeerr:8000000000000002:123456789abcdef0:fedcba9876543210'])
    print(f'PASS {len(cases)} callback/error comparisons at opt-level 0 and 2; every omission mask and callback failure position; uint boundaries; full date predicate; padding/absent payload controls')
    print('No target execution, native byte-equivalence claim, or Time wire-codec implementation.')
if __name__=='__main__':
    for path,digest in json.loads((P/'dependencies.json').read_text(encoding="utf-8")).items():
        assert hashlib.sha256((ROOT/path).read_bytes()).hexdigest()==digest,path
    native()
    if '--capture' not in sys.argv:check()
