"""Static, complete-FDE comparison. Only independently authored Rust is executed."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
import capstone
import elftools

HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]
sys.path.insert(0,str(HERE.parent/'RE-009-node115-abci-round-outcome-map'))
import record as elf
FLAGS=['rustc','+1.95.0','--edition=2024','--emit=obj','-Copt-level=3',
       '-Coverflow-checks=yes','-Ccodegen-units=8','-Clto=thin','-Awarnings']

def sha(data): return hashlib.sha256(data).hexdigest()

def build(out,text):
    out.mkdir(parents=True,exist_ok=True)
    text=text.replace('../../../src/',str(ROOT/'src')+'/').replace(
        '../RE-009-node115-abci-history-split-off/',str(HERE.parent/'RE-009-node115-abci-history-split-off')+'/')
    (out/'probe.rs').write_text(text, encoding="utf-8")
    subprocess.run([*FLAGS,str(out/'probe.rs'),'--out-dir',str(out)],check=True,cwd=ROOT)
    return list(elf.functions(out,'_ZN'))+list(elf.functions(out,'publish'))

def one(units,token):
    found=[u for u in units if token in u[1]]
    assert len(found)==1,(token,len(found))
    return found[0]

def equal_except_fields(source,target,fields):
    mask={i for f,_,_ in fields for i in range(f['offset'],f['offset']+4)}
    return len(source)==len(target) and all(x==y for i,(x,y) in enumerate(zip(source,target)) if i not in mask)

def bridge_is_backward(units):
    _,_,body,fields=one(units,'9tree_back17h')
    return (len(body)==5 and body[0]==0xe9 and len(fields)==1 and
            'btree..map..Iter' in fields[0][1] and '9next_back17h' in fields[0][1])

def run(out):
    original=(HERE/'probe.rs').read_text(encoding="utf-8")
    target=elf.Target()
    assert sha(target.data)=="a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
    units=build(out/'first',original)
    repeat=build(out/'repeat',original)
    obj,symbol,body,fields=one(units,'publish')
    assert body==one(repeat,'publish')[2] and fields==one(repeat,'publish')[3]
    assert bridge_is_backward(units)
    bridge=one(units,'9tree_back17h')
    # The bridge is explicit: a five-byte compiler tail jump, not the native tree body.
    records=[];transcript=[]
    for start,insert,split,step in [(0x5a03fa0,0x4dd45c0,0x4de5ad0,0x4e2a530),
                                  (0x5a046f0,0x4dce8b0,0x4de4a60,0x4e2a4e0)]:
        native=target.body(start)
        assert len(body)==1868 and equal_except_fields(body,native,fields)
        decoded=target.disassemble(start,native)
        starts={i.address for i in decoded}
        for i in decoded:
            if i.group(capstone.CS_GRP_JUMP) and i.operands[0].type==capstone.x86_const.X86_OP_IMM:
                dest=i.operands[0].imm
                if start<=dest<start+len(native): assert dest in starts
        edges=elf.operands(decoded,start,start+len(native))
        assert set(edges)=={f['offset'] for f,_,_ in fields}
        placed=bytearray(body);bindings=[]
        for field,ref,location in fields:
            i=field['offset'];inst,dest=edges[i]
            row={**field,'instruction':hex(inst.address),'source_symbol':ref,'target':hex(dest)}
            if '6insert17h' in ref:
                assert dest==insert
                row['closure']='signature/role binding; inserted-value helper body not compared'
            elif '9split_off17h' in ref:
                assert dest==split
                row['closure']='signature/role binding; this compiled split helper not compared'
            elif '9tree_back17h' in ref:
                assert dest==0x514dc20
                row['closure']='outlined bridge to std reverse iterator; five-byte source bridge differs from target callee'
            elif '9next_back17h' in ref:
                assert 'probe..map..Iter' in ref and dest==step
                row['closure']='hybrid reverse step; independently compared below'
            elif 'Drop$GT$4drop17h' in ref:
                assert 'btree..map..BTreeMap' in ref and dest==0x5248d30
                row['closure']='typed tree drop; body not compared'
            elif ref=='sdallocx':
                assert field['kind']==9 and dest==0x64df4a0 and target.relative[dest]==0x635de30
                row['got_pointee']='0x635de30'
                row['closure']='allocator ABI binding only; target allocator not linked or executed'
            else:
                assert ref=='_Unwind_Resume' and dest==0x63f0a50
                assert target.read(dest,2)==b'\xff\x25'
                slot=dest+6+struct.unpack('<i',target.read(dest+2,4))[0]
                assert slot==0x64ee178
                row['plt_slot']=hex(slot)
                row['closure']='PLT slot binding; unwinder body and LSDA not compared'
            struct.pack_into('<i',placed,i,dest-(start+i+4))
            bindings.append(row)
            corrupted=bytearray(native);corrupted[i]^=1
            assert equal_except_fields(body,corrupted,fields)
            assert elf.operands(target.disassemble(start,corrupted),start,start+len(native))[i][1]!=dest
        assert bytes(placed)==native
        assert sum(x['target']==hex(step) for x in bindings)==43
        assert sum(x['target']=='0x514dc20' for x in bindings)==7
        corrupted=bytearray(native);corrupted[0]^=1
        assert not equal_except_fields(body,corrupted,fields)
        assert not equal_except_fields(body,native+b'\xcc',fields)
        sec=target.section(start)
        records.append({'va':hex(start),'end':hex(start+len(native)),'fde':target.fdes[start],
            'file_offset':hex(sec['offset']+start-sec['address']),'bytes':len(body),
            'raw_equal_bytes':sum(x==y for x,y in zip(body,native)),
            'non_relocation_equal_bytes':len(body)-len(fields)*4,
            'target_sha256':sha(native),'placed_sha256':sha(placed),'bindings':bindings})
        # Compact original entry and split/drop/landing-pad output, not whole dumps.
        transcript.append(f'FDE {start:#x}..{start+len(native):#x}; omitted middle recorded by all relocation rows')
        transcript += [f'{i.address:08x} {i.bytes.hex():32} {i.mnemonic} {i.op_str}'
                       for i in decoded if i.address<start+0x30 or i.address>=start+0x68b]
    # Existing 74-byte helper is a dependency check, with no new byte credit.
    hybrid=one(units,'probe..map..Iter')
    _,_,hb,hf=hybrid
    assert equal_except_fields(hb,target.body(0x4e2a530),hf)
    assert len(hf)==1 and '9tree_back17h' in hf[0][1]
    callers=[]
    for site,wanted in [(0x5a07fea,0x5a03fa0),(0x5a08ac7,0x5a046f0)]:
        fde,= [r for r in target.fdes.values() if r['start']<=site<r['end']]
        insns=target.disassemble(fde['start'],target.body(fde['start']))
        edges=elf.operands(insns,fde['start'],fde['end'])
        found=[i for i,d in edges.values() if d==wanted]
        assert len(found)==1
        callers.append({'fde':fde,'call':hex(found[0].address),'target':hex(wanted),'bytes':found[0].bytes.hex()})
    controls=[];negative=None
    lifetime=original.replace('let cutoff = m.iter().rev().nth(49).map(|(&key,_)| key);\n        if let Some(cutoff) = cutoff {',
                              'if let Some((&cutoff,_)) = m.iter().rev().nth(49) {')
    assert lifetime!=original
    for label,text in [('borrowed-cutoff-lifetime',lifetime),
                       ('rank-49-instead-of-50',original.replace('nth(49)','nth(48)')),
                       ('trim-only-at-52',original.replace('m.len() > 50','m.len() > 51')),
                       ('forward-tree-bridge',original.replace('{ rows.next_back() }','{ rows.next() }'))]:
        changed=build(out/label,text)
        _,_,b,f=one(changed,'publish')
        match=equal_except_fields(b,target.body(0x5a03fa0),f)
        backwards=bridge_is_backward(changed)
        assert not (match and backwards),label
        row={'control':label,'bytes':len(b),'non_relocation_match':match,'backward_bridge':backwards,'rejected':True}
        if label=='borrowed-cutoff-lifetime':
            assert len(b)==1868
            mask={i for field,_,_ in f for i in range(field['offset'],field['offset']+4)}
            row['different_non_relocation_offsets']=[i for i,(x,y) in enumerate(zip(b,target.body(0x5a03fa0))) if i not in mask and x!=y]
            assert len(row['different_non_relocation_offsets'])==8
            negative=b
        controls.append(row)
    subprocess.run(['rustc','+1.95.0','--edition=2024','--test','-Copt-level=3',
        '-Coverflow-checks=yes','-Awarnings',str(HERE/'probe.rs'),'-o',str(out/'cases')],check=True)
    tests=subprocess.check_output([str(out/'cases'),'--nocapture'],text=True);print(tests)
    (out/'tests.txt').write_text(tests, encoding="utf-8")
    report={'target_sha256':sha(target.data),'compiler':subprocess.check_output(['rustc','+1.95.0','-Vv'],text=True),
        'capstone':capstone.__version__,'pyelftools':elftools.__version__,'flags':FLAGS,
        'source_inputs':{str(p.relative_to(ROOT)):sha(p.read_bytes()) for p in [HERE/'probe.rs',HERE/'cases.rs',
          ROOT/'src/node115-base/src/l1_map.rs',HERE.parent/'RE-009-node115-abci-history-split-off/probe/alloc.rs']},
        'source_symbol':symbol,'source_sha256':sha(body),'records':records,'callers':callers,
        'bridge':{'symbol':bridge[1],'bytes_hex':bridge[2].hex(),'relocations':[dict(**f,symbol=s) for f,s,_ in bridge[3]],
                  'limitation':'source bridge has an extra tail-jump boundary; native helper identity is not established by wrapper placement'},
        'controls':controls,'negative_sha256':sha(negative),
        'totals':{'source_bodies':1,'source_bytes':1868,'target_instances':2,'relocations_per_instance':len(fields),
                  'non_relocation_bytes_per_instance':len(body)-len(fields)*4,'placed_equal_bytes_per_instance':1868,
                  'new_helper_byte_credit':0,'full_link_identity':False}}
    (out/'comparison.json').write_text(json.dumps(report,indent=2)+'\n', encoding="utf-8")
    (out/'compiler.bin').write_bytes(body);(out/'wrapper-negative.bin').write_bytes(negative)
    (out/'target.txt').write_text('\n'.join(line.rstrip() for line in transcript)+'\n', encoding="utf-8")
    return report

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--out',type=Path,required=True);p.add_argument('--write',action='store_true')
    a=p.parse_args();out=a.out.resolve();report=run(out)
    for name in ['comparison.json','compiler.bin','wrapper-negative.bin','target.txt']:
        if a.write:(HERE/name).write_bytes((out/name).read_bytes())
        else:assert (HERE/name).read_bytes()==(out/name).read_bytes(),name
    print(json.dumps(report['totals'],sort_keys=True))
