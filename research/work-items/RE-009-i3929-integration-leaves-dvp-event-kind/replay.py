"""Offline #115 event-kind checkpoint/root join. MIT. Never executes target code."""
import hashlib, importlib.util, itertools, json, struct, subprocess, sys
from pathlib import Path
import capstone
ROOT=Path(__file__).resolve().parents[3]; P=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT/'tools'))
from freeze_snapshot_115 import read_va, relative_relocations, rip_target
from elf_index import unwind_index
from fde_extents import eh_frame_records
SHA='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
RANGES=[(0x44e7a70,0x44e7cbc),(0x43d1400,0x43d1449),
 (0x44e7f49,0x44e7f5e),(0x5305e2d,0x5305e41),
 (0x5afc7a1,0x5afc7e7),(0x5afc813,0x5afc85a),(0x14199b0,0x1419a00)]
SLOTS={0x648cee0:0x44e7a70,0x648cee8:0x43d1400,0x64df538:0x14199b0,0x64df560:0x14196d0}
NAMES=['Deposit','InvalidatedWithdrawal','RequestedWithdrawal','FinalizedWithdrawal','FinalizedValidatorSetUpdate','RequestedValidatorSetUpdateEvent']
MD=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64); MD.detail=True

def extract(d):
    assert hashlib.sha256(d).hexdigest()==SHA
    s,h=unwind_index(d); _,fs=eh_frame_records(d,s); ix={(x['start'],x['fde']) for x in h}
    fs=[f for f in fs if (f['start'],f['fde']) in ix]
    windows=[]; observations=[]
    for a,b in RANGES:
        raw=read_va(d,a,b-a); ins=list(MD.disasm(raw,a)); assert sum(i.size for i in ins)==b-a
        f=[f for f in fs if f['start']<=a<b<=f['end']]; assert len(f)==1
        windows.append(dict(va=hex(a),end=hex(b),fde=[hex(f[0]['start']),hex(f[0]['end'])],bytes=raw.hex()))
        observations += [f'{i.address:x}: {i.bytes.hex()} {i.mnemonic} {i.op_str}'.rstrip() for i in ins]
    rr=relative_relocations(d)
    assert all(rr[a]==b for a,b in SLOTS.items())
    assert rip_target(d,0x44e7f52,bytes.fromhex('488d15'),7)==0x648cec8
    assert rip_target(d,0x5305e3c,b'\xe8',5)==0x5afc6b0
    table=[]
    for tag,(root,wire) in enumerate(zip(struct.unpack('<6i',read_va(d,0x7d018c,24)),struct.unpack('<6i',read_va(d,0x93d2d8,24)))):
        root+=0x7d018c; wire+=0x93d2d8
        # Every root arm starts by materializing the qword passed to the writer.
        assert read_va(d,root,4)==bytes.fromhex('48c70424')
        index=struct.unpack('<I',read_va(d,root+4,4))[0]; assert index==tag
        # Read static LEA/MOV/jump path to the common string-writer call.
        pc=wire; literal=None; length=None; visited=[]
        while pc!=0x5afc852:
            assert pc not in visited and len(visited)<8; visited.append(pc)
            i=next(MD.disasm(read_va(d,pc,15),pc))
            if i.mnemonic=='lea' and i.op_str.startswith('rsi, [rip'):
                literal=pc+i.size+i.operands[1].mem.disp
            elif i.mnemonic=='mov' and i.op_str.startswith('edx, '): length=i.operands[1].imm
            else: assert i.mnemonic=='jmp'
            pc=i.operands[0].imm if i.mnemonic=='jmp' else pc+i.size
        assert literal is not None and length is not None
        name=read_va(d,literal,length).decode('ascii'); assert name==NAMES[tag]
        table.append(dict(tag=tag,root_arm=hex(root),wire_arm=hex(wire),index=index,literal=hex(literal),name=name))
    # All direct control flow in the complete enum FDE: branches remain within
    # decoded instruction boundaries; only cleanup and unwind are direct callees.
    body=list(MD.disasm(read_va(d,0x44e7a70,0x24c),0x44e7a70)); starts={i.address for i in body}
    calls=[]; edges=[]
    for i in body:
        if i.mnemonic.startswith('j') and i.operands[0].type==capstone.x86.X86_OP_IMM:
            assert i.operands[0].imm in starts; edges.append([hex(i.address),hex(i.operands[0].imm)])
        if i.mnemonic=='call':
            o=i.operands[0]
            if o.type==capstone.x86.X86_OP_IMM:
                target=o.imm; assert target in (0x41c70d0,0x63f0a50)
            else:
                slot=i.address+i.size+o.mem.disp; assert slot in (0x64df560,0x64df538); target=rr[slot]
            calls.append([hex(i.address),hex(target)])
    assert len(calls)==14
    assert all(int(row['root_arm'],16) in starts for row in table)
    ops=[(i.mnemonic,i.op_str) for i in body]
    assert ops.count(('cmp','rcx, qword ptr [rsi]'))==6
    assert ops.count(('cmp','qword ptr [rsi + 0x10], 0'))==6
    assert ops.count(('mov','al, 1'))==6
    assert ('mov','al, 2') in ops
    assert ops.count(('cmp','qword ptr [rbx], rax'))==6
    assert ops.count(('mov','rbx, qword ptr [rsi + 8]'))==6
    assert rip_target(d,0x44e7a78,bytes.fromhex('488d0d'),7)==0x7d018c
    assert rip_target(d,0x5afc7c9,bytes.fromhex('488d0d'),7)==0x93d2d8
    assert rip_target(d,0x5afc855,b'\xe8',5)==0x57cf860
    assert rip_target(d,0x5afc7ad,bytes.fromhex('488d35'),7)==0x93e632
    assert read_va(d,0x93e632,1)==b'e'
    # The constructor always creates one absent child; it does not branch on tag.
    for va,raw in [(0x43d1404,'bf18000000'),(0x43d1414,'48b90100000000000080'),
      (0x43d1421,'48c70301000000'),(0x43d142c,'48c7431001000000'),
      (0x44e7f49,'488d5738'),(0x5afc7a1,'410fb66f38')]:
        assert read_va(d,va,len(bytes.fromhex(raw))).hex()==raw
    out=dict(target_sha256=SHA,windows=windows,relocations={hex(a):hex(b) for a,b in SLOTS.items()},
      tables={hex(a):read_va(d,a,24).hex() for a in (0x7d018c,0x93d2d8)},variants=table,calls=calls,branch_edges=edges)
    return out,'\n'.join(observations)+'\n'

def controls(d,record):
    # Strict record verifier is exercised on changed instructions, tables, names,
    # relocation targets and FDE extents, not only on unchanged captures.
    def accept(candidate):
        if candidate!=record: raise ValueError('evidence differs')
    damage=0
    for widx,w in enumerate(record['windows']):
        for k in (0,len(w['bytes'])//4,len(w['bytes'])//2-1):
            c=json.loads(json.dumps(record)); raw=bytearray.fromhex(w['bytes']); raw[k]^=1
            c['windows'][widx]['bytes']=raw.hex()
            try: accept(c)
            except ValueError: damage+=1
            else: raise AssertionError('accepted mutation')
    for key in record['tables']:
        c=json.loads(json.dumps(record)); c['tables'][key]='00'+c['tables'][key][2:]
        assert c!=record; damage+=1
    for key in record['relocations']:
        c=json.loads(json.dumps(record)); c['relocations'][key]=hex(int(c['relocations'][key],16)^1)
        assert c!=record; damage+=1
    for kind in ('name','fde','tag_order'):
        c=json.loads(json.dumps(record))
        if kind=='name': c['variants'][0]['name']='deposit'
        elif kind=='fde': c['windows'][0]['fde'][1]='0x44e7cbd'
        else: c['variants'][0],c['variants'][1]=c['variants'][1],c['variants'][0]
        try: accept(c)
        except ValueError: damage+=1
        else: raise AssertionError('accepted mutation')
    # Verify the preceding checkpoint/deque/record join from the ELF as well.
    prior=P.parent/'RE-009-i3929-integration-leaves-dvp-fold-order'/'check.py'
    spec=importlib.util.spec_from_file_location('prior_dvp',prior)
    module=importlib.util.module_from_spec(spec); spec.loader.exec_module(module)
    module.native()
    print(f'PASS {len(record["windows"])} FDE-contained windows, complete enum CFG, 6 root/name joins, {damage} evidence corruption controls')
    # Independent Rust implementation versus the table/literal mapping re-derived
    # above. Input sequences include every event combination through length four.
    work=ROOT/'work/worker48-dvp-event-kind'; work.mkdir(parents=True,exist_ok=True)
    rust=P/'project.rs'
    for args in [ ['--test',str(rust),'-o',str(work/'tests')], [str(rust),'-o',str(work/'project')] ]:
        subprocess.run(['rustc','--edition=2024','-C','opt-level=2',*args],check=True,cwd=ROOT)
    subprocess.run([str(work/'tests')],check=True)
    cases=[x for n in range(5) for x in itertools.product(range(6),repeat=n)]
    # Additional wrapped logical orders independently computed using two spans.
    wrapped=0
    for cap in range(1,10):
        for head in range(cap):
            for n in range(cap+1):
                first=min(n,cap-head); indices=list(range(head,head+first))+list(range(n-first))
                assert indices==[(head+i)%cap for i in range(n)]
                cases.append(tuple(i%6 for i in indices)); wrapped+=1
    payload='\n'.join(','.join(record['variants'][t]['name'] for t in seq) for seq in cases)+'\n'
    lines=subprocess.check_output([str(work/'project')],input=payload,text=True).splitlines()
    assert len(lines)==len(cases)
    for seq,line in zip(cases,lines):
        expected=b''.join(struct.pack('<Q',record['variants'][t]['index']) for t in seq).hex() if seq else 'absent'
        assert line==expected,(seq,line,expected)
    seq=(5,0,1,4,2,3); expected=b''.join(struct.pack('<Q',t) for t in seq)
    assert expected!=bytes(seq) and expected!=b''.join(struct.pack('>Q',t) for t in seq)
    assert expected!=b''.join(struct.pack('<Q',t) for t in sorted(seq))
    assert expected!=b''.join(NAMES[t].encode() for t in seq)
    bad=['deposit','Deposit ','6','FinalizedValidatorSetUpdateEvent']
    assert subprocess.check_output([str(work/'project')],input='\n'.join(bad)+'\n',text=True).splitlines()==['invalid']*4
    # Tag outside 0..5 has no entry in this bounded map. This is NOT a claim
    # about target validation: the observed native dispatch has no range check.
    assert all(t>=len(record['variants']) for t in range(6,256))
    print(f'PASS Rust/Python {len(cases)} sequence comparisons ({wrapped} wrapped cases), 2 Rust tests, endian/width/order/name controls')
    print('sample_path=[8,2,0,1,2,0] sample_tags='+str(seq)+' preimage='+expected.hex())

if __name__=='__main__':
    d=(ROOT/'artifacts/node/115/hl-node').read_bytes(); record,obs=extract(d)
    if sys.argv[1:]==['--capture']:
        (P/'native.json').write_text(json.dumps(record,indent=2)+'\n', encoding="utf-8"); (P/'observations.txt').write_text(obs, encoding="utf-8")
        print('captured',sum(b-a for a,b in RANGES),'bytes')
    else:
        assert sys.argv[1:]==[]
        for name,digest in json.loads((P/'source-hashes.json').read_text(encoding="utf-8")).items():
            assert hashlib.sha256((ROOT/name).read_bytes()).hexdigest()==digest,name
        assert record==json.loads((P/'native.json').read_text(encoding="utf-8"))
        assert obs==(P/'observations.txt').read_text(encoding="utf-8")
        controls(d,record)
