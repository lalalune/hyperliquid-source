"""MIT: no-argument, offline #115 event name / root preimage identity replay."""
import hashlib, itertools, json, struct, subprocess, sys
from pathlib import Path
import capstone
P=Path(__file__).resolve().parent; ROOT=P.parents[2]
sys.path.insert(0,str(ROOT/'tools'))
from freeze_snapshot_115 import read_va, relative_relocations, rip_target
from elf_index import unwind_index
from fde_extents import eh_frame_records
DIGEST='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
NAMES=['Deposit','InvalidatedWithdrawal','RequestedWithdrawal','FinalizedWithdrawal',
       'FinalizedValidatorSetUpdate','RequestedValidatorSetUpdateEvent']
def inspect():
    dependencies={str(p.relative_to(ROOT)):hashlib.sha256(p.read_bytes()).hexdigest()
        for p in [ROOT/'tools'/n for n in ['freeze_snapshot_115.py','elf_index.py','fde_extents.py']]}
    if '--capture' in sys.argv:
        (P/'dependencies.json').write_text(json.dumps(dependencies,indent=2)+'\n', encoding="utf-8")
    else: assert dependencies==json.loads((P/'dependencies.json').read_text(encoding="utf-8"))
    data=(ROOT/'artifacts/node/115/hl-node').read_bytes()
    assert hashlib.sha256(data).hexdigest()==DIGEST
    sections,index=unwind_index(data); _,fdes=eh_frame_records(data,sections)
    indexed={(f['start'],f['fde']) for f in index}
    fdes=[f for f in fdes if (f['start'],f['fde']) in indexed]
    md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    # Previously established callers retained as compact joins; new enum body complete.
    ranges=[(0x44e70ce,0x44e70e3),(0x5afbb54,0x5afbb81),
      (0x450e330,0x450e4d3),(0x3d3bc50,0x3d3bcb5),(0x44e7f20,0x44e8004),
      (0x5305f7b,0x5305f8f),(0x5afc378,0x5afc3ca),
      (0x5afc3e9,0x5afc464),(0x5afc513,0x5afc554),
      (0x14199b0,0x1419a00),(0x141989b,0x14198af),(0x14197ef,0x1419802)]
    ctor=next(f for f in fdes if f['start']==0x43d1400)
    ranges.append((ctor['start'],ctor['end']))
    f=next(f for f in fdes if f['start']==0x44e7a70)
    assert f['end']==0x44e7cbc
    ranges.append((f['start'],f['end']))
    windows=[]; text=[]
    for a,b in ranges:
        raw=read_va(data,a,b-a); ins=list(md.disasm(raw,a))
        assert sum(i.size for i in ins)==len(raw)
        f=next(f for f in fdes if f['start']<=a<b<=f['end'])
        windows.append(dict(start=hex(a),end=hex(b),fde=[hex(f['start']),hex(f['end'])],bytes=raw.hex()))
        text.extend(f'{i.address:x}: {i.bytes.hex()} {i.mnemonic} {i.op_str}'.rstrip() for i in ins)
        if a==0x44e7a70:
            starts={i.address for i in ins}
            for i in ins:
                if i.mnemonic.startswith('j') and i.op_str.startswith('0x'):assert int(i.op_str,16) in starts
    root_arms=[0x44e7a88,0x44e7bdc,0x44e7b32,0x44e7b87,0x44e7add,0x44e7c2a]
    writer_arms=[0x5afc3f9,0x5afc513,0x5afc441,0x5afc44a,0x5afc415,0x5afc536]
    tables={}
    for addr,arms in [(0x7d018c,root_arms),(0x93d2c0,writer_arms)]:
        raw=read_va(data,addr,24)
        assert [addr+x for x in struct.unpack('<6i',raw)]==arms
        tables[hex(addr)]=raw.hex()
    # Decode actual jump-arm operands, not a source-level enum declaration.
    strings=[]
    for tag,(a,w,name) in enumerate(zip(root_arms,writer_arms,NAMES)):
        assert read_va(data,a,8)==bytes.fromhex('48c70424')+struct.pack('<I',tag)
        s=rip_target(data,w,bytes.fromhex('488d35'),7)
        assert read_va(data,s,len(name))==name.encode()
        # Shared length 19 for tags 2 and 3; other arms set EDX immediately.
        length_site=0x5afc451 if tag in [2,3] else w+7
        assert read_va(data,length_site,5)==b'\xba'+struct.pack('<I',len(name))
        strings.append(dict(tag=tag,arm=hex(w),va=hex(s),name=name,length_site=hex(length_site)))
    rel=relative_relocations(data)
    joins={0x648c9e8:0x450e330,0x648e258:0x3d3bc50,0x64798f0:0x44e7f20,
           0x648cee0:0x44e7a70,0x648cee8:0x43d1400,0x64df560:0x14196d0,0x64df538:0x14199b0}
    for slot,target in joins.items():assert rel[slot]==target
    calls={0x5afbb7c:0x5281fd0,0x5282120:0x5305ca0,0x528217e:0x5305ca0,
           0x5305f8a:0x5afc290,0x44e7ff7:0x41ad070}
    # Bridge2 dvp field and the owned-buffer tuple/payload path.
    for a,b in calls.items():assert rip_target(data,a,b'\xe8',5)==b
    for a in [0x44e7aca,0x44e7b1f,0x44e7b74,0x44e7bc9,0x44e7c1a,0x44e7c60]:
        assert rip_target(data,a,b'\xff\x15',6)==0x64df560
    assert rip_target(data,0x44e7c85,b'\xff\x15',6)==0x64df538
    rec=dict(target_sha256=DIGEST,windows=windows,tables=tables,strings=strings,
             relocations={hex(a):hex(b) for a,b in joins.items()},calls={hex(a):hex(b) for a,b in calls.items()})
    rendered='\n'.join(text)+'\n'
    if '--capture' in sys.argv:
        (P/'native.json').write_text(json.dumps(rec,indent=2)+'\n', encoding="utf-8");(P/'observations.txt').write_text(rendered, encoding="utf-8")
    else:
        assert rec==json.loads((P/'native.json').read_text(encoding="utf-8"))
        assert rendered==(P/'observations.txt').read_text(encoding="utf-8")
    # Comparator controls against the frozen expectation, separately from semantics.
    frozen=json.loads((P/'native.json').read_text(encoding="utf-8"))
    controls=0
    for field in ['tables','relocations']:
        for key in frozen[field]:
            bad=json.loads(json.dumps(rec));v=bad[field][key]
            bad[field][key]=('00' if v[:2]!='00' else '01')+v[2:]
            assert bad!=frozen; controls+=1
    body=next(w for w in rec['windows'] if w['start']=='0x44e7a70')
    for n in range(len(bytes.fromhex(body['bytes']))):
        bad=json.loads(json.dumps(rec));w=bad['windows'][-1];b=bytearray.fromhex(w['bytes']);b[n]^=1;w['bytes']=b.hex()
        assert bad!=frozen;controls+=1
    print(f'PASS {len(windows)} FDE-contained windows; complete 588-byte event visitor; 6 name/tag joins; {controls} snapshot corruption controls')
    return rec

def checks():
    lines=[]; expected=[]
    def add(line,want):lines.append(line);expected.append(want)
    for n in range(5):
        for tags in itertools.product(range(6),repeat=n):
            add('names '+' '.join(NAMES[t] for t in tags), b''.join(struct.pack('<Q',t) for t in tags).hex() if n else 'unvisited')
    for name in ['deposit','RequestedValidatorSetUpdate','FinalizedValidatorSetUpdateEvent','unknown']:
        add('names '+name,'error')
    for cap in range(13):
        for head in range(max(1,cap)):
            for count in range(cap+1):
                for poison in [0,255]:
                    tags=[(i*5+head)%6 for i in range(cap)]
                    want=b''.join(struct.pack('<Q',tags[(head+j)%cap]) for j in range(count)).hex() if count else 'unvisited'
                    add(f'ring {head} {count} {poison} '+' '.join(map(str,tags)),want)
    for tag in range(6,256):add(f'ring 0 1 0 {tag}','error')
    for line in ['ring 0 1 0','ring 1 0 0','ring 1 1 0 0','ring 0 2 0 0']:
        add(line,'error')
    # Invalid dead storage is not visited; repeated values remain repeated.
    add('ring 1 1 0 255 4','0400000000000000')
    add('ring 0 2 0 4 4','04000000000000000400000000000000')
    slot_cases=0
    for prev in range(7):
        for key in ['e','event_type','E','event_Type','event_typeX','b','t','i','h']:
            for value in list(map(str,range(6)))+['err']:
                old=None if prev==6 else prev; current=old
                called=False; status='Ok(())'
                if key in ['e','event_type']:
                    if old is not None: status='Err(Duplicate)'
                    else:
                        called=True
                        if value=='err':status='Err(Decode(77))'
                        else:current=int(value)
                slot='None' if current is None else f'Some({current})'
                published='Err(Missing)' if current is None else 'Ok(())'
                byte=0xab if current is None else current
                add(f'slot {prev} {key} {value}',f'{status}|{str(called).lower()}|{slot}|{published}|{byte:02x}')
                slot_cases+=1
    print(f'CHECK {slot_cases} decoder event-field callback/publication cases')
    work=ROOT/'work/next-nine-48/event-tags';work.mkdir(parents=True,exist_ok=True)
    source=(P/'project.rs').read_text(encoding="utf-8"); driver=(P/'check.rs').read_text(encoding="utf-8")
    def run(directory,opt):
        binary=work/f'check-{opt}'
        subprocess.run(['rustc','--edition=2024','-C',f'opt-level={opt}',str(directory/'check.rs'),'-o',str(binary)],check=True)
        result=subprocess.run([str(binary)],input='\n'.join(lines)+'\n',text=True,capture_output=True)
        if result.returncode:
            if directory==P:raise RuntimeError(result.stderr)
            return ['MUTANT FAILED: '+str(result.returncode)]
        return result.stdout.splitlines()
    print(subprocess.check_output(['rustc','--version'],text=True).strip())
    for opt in [0,2]:assert run(P,opt)==expected
    mutants=[source.replace('tag as u64','(5-tag) as u64'),
             source.replace('.to_le_bytes()', '.to_be_bytes()'),
             source.replace('row[0x48]','row[0x47]'),
             source.replace('records[head..head+suffix].iter().chain(records[..count-suffix].iter())','records[..count].iter()'),
             source.replace('return Ok(None);','return Ok(Some(Vec::new()));'),
             source.replace(' && key != "event_type"',''),
             source.replace('if slot.is_some()','if false'),
             source.replace('payload[0x38] = value','payload[0x37] = value')]
    for n,mutant in enumerate(mutants):
        assert mutant!=source
        directory=work/f'mutant-{n}';directory.mkdir(exist_ok=True)
        (directory/'project.rs').write_text(mutant, encoding="utf-8");(directory/'check.rs').write_text(driver, encoding="utf-8")
        assert run(directory,0)!=expected
    print(f'PASS {len(lines)} cross-representation cases at opt-level 0 and 2; 8 compiled mutants rejected')
    print('No target execution; no real-checkpoint parity; engine/formats/gates unchanged')
if __name__=='__main__':
    inspect()
    from decoder_join import verify
    verify()
    checks()
