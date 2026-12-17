"""Compare complete rustc bodies with authenticated #115 FDEs. No target execution."""
from pathlib import Path
from collections import Counter
import sys, json, tempfile, subprocess as sp, capstone
q=Path(__file__).resolve().parent.relative_to(Path.cwd())
sys.path.insert(0,str(q.parent/'perp-wire-grid'))
from check import elf, md
print('capstone',capstone.__version__)
corpus=q.parent.parent/'RE-001-mixed-tuple-threshold-115'
stim=(corpus/'inputs.jsonl').read_bytes()
answers=(corpus/'expected.jsonl').read_bytes()
assert elf.sha(stim)=='88744406c22f558845eac5d3d6223e4947927d5b80b33c2ec9e72c70f199c6ab'
assert elf.sha(answers)=='fedd92852934fddb4b4cd1459bc34ec8f2a1def6e4879c96f49144756c9c6a0a'
print('sealed',elf.sha(stim),elf.sha(answers))
flags=['rustc','-O','--edition=2024','--crate-type','lib','--emit=obj,link','leaf.rs']
extra=['-Cno-prepopulate-passes','-Cpasses=function(lower-expect,sroa,early-cse),inline,function(lower-expect,sroa,early-cse)',
       '-Cllvm-args=-disable-machine-sink','-Cllvm-args=-enable-ext-tsp-block-placement']
sites=[(0x517a670,0x517adc5,0x55ff9e0,'compact'),(0x28946b0,0x2894df8,0x2c6f290,'compact'),
       (0x517b760,0x517beb5,0x55ff970,'extended')]

def symbols(path):
    table={}
    for line in sp.check_output(['nm','-S',path],text=True).splitlines():
        fields=line.split()
        if len(fields)==4 and fields[3] in ['compact','extended']:
            a,n,k,name=fields
            assert k=='T' and name not in table
            table[name]=(int(a,16),int(n,16))
    return table

def build(tmp,opts):
    print(*flags,*opts)
    sp.run(flags+opts,cwd=tmp,check=True)
    obj=(tmp/'leaf.o').read_bytes()
    table=symbols(tmp/'leaf.o')
    print('object',elf.sha(obj),table)
    result={}
    for label,(addr,length) in table.items():
        raw=elf.section(obj,'.text.'+label)
        assert (addr,length)==(0,len(raw))
        assert all(s['name']!='.rela.text.'+label for s in elf.sections(obj))
        result[label]=raw
        print(label,len(raw),raw.hex())
    return obj,result

def code_at(va):
    raw=elf.read(va,elf.ends[va]-va)
    code={i.address:i for i in md.disasm(raw,va)}
    assert sum(i.size for i in code.values())==len(raw)
    print('FDE',hex(va),hex(elf.ends[va]),elf.sha(raw))
    return raw,code

def compare(tmp):
    rows=[]
    for name in ['leaf.rs','run.rs','baseline.rs']:
        data=(q/name).read_bytes()
        print(name,elf.sha(data))
        (tmp/name).write_bytes(data)
    cmd=flags[:-1]+['baseline.rs']
    print(*cmd)
    sp.run(cmd,cwd=tmp,check=True)
    baseline=elf.section((tmp/'baseline.o').read_bytes(),'.text.first')
    print('baseline extent mismatch',len(baseline),baseline.hex())
    assert len(baseline)==87
    _,ordinary=build(tmp,[])
    _,previous=build(tmp,extra[:-1])
    obj,bodies=build(tmp,extra)
    assert (obj,bodies)==build(tmp,extra)
    for caller,site,va,label in sites:
        _,parent=code_at(caller)
        call=parent[site]
        assert call.mnemonic=='call' and call.op_str==hex(va)
        print('xref',hex(site),call.bytes.hex(),call.op_str)
        assert parent[site+5].mnemonic in ['cmp','or']
        target,code=code_at(va)
        assert len(code)==28 and list(code.values())[-1].mnemonic=='ret'
        for a,i in code.items():
            assert 'rip' not in i.op_str and i.mnemonic!='call'
            if i.mnemonic.startswith('j'):
                assert int(i.op_str,16) in code
            print(hex(a),i.bytes.hex(),i.mnemonic,*([i.op_str] if i.op_str else []))
        raw=bodies[label]
        assert len(ordinary[label])==88 and len(previous[label])==100
        offsets=[j for j in range(100) if target[j]!=previous[label][j]]
        print('ordinary extent mismatch 88 vs 100, prior unequal offsets',offsets)
        assert offsets
        assert raw==target and len(raw)==100
        assert all(raw[:j]+bytes([raw[j]^1])+raw[j+1:]!=target for j in range(100))
        assert raw[:-1]!=target and raw+b'\0'!=target
        other=bodies['extended' if label=='compact' else 'compact']
        diff=[i for i in range(100) if other[i]!=target[i]]
        assert len(diff)==8
        print('raw 100/100, byte mutants 100 rejected, short/long rejected, wrong layout offsets',diff)
        (tmp/(label+'.hex')).write_text(raw.hex()+'\n')
        rows.append(dict(label='Perpetual order activation '+label+' '+hex(va),component='assets',
            dependency=None,target_sha256=elf.sha(elf.target),va=hex(va),size=len(raw),
            source=label+'.hex',encoding='hex',offset=0,source_sha256=elf.sha(raw),
            rust_sha256=elf.sha((tmp/'leaf.rs').read_bytes()),target_body_sha256=elf.sha(target),
            raw_equal=100,raw_differences=[],relocations=[],caller=hex(caller),call_site=hex(site)))
    (tmp/'placement.json').write_text(json.dumps(rows,indent=2)+'\n')
    cmd=['rustc','-O','--edition=2024','run.rs','--extern','leaf=libleaf.rlib','-o','run']
    print(*cmd)
    sp.run(cmd,cwd=tmp,check=True)
    exe=(tmp/'run').read_bytes()
    text,=[s for s in elf.sections(exe) if s['name']=='.text']
    linked=symbols(tmp/'run')
    assert linked.keys()==bodies.keys()
    for name,(addr,n) in linked.items():
        start=text['offset']+addr-text['address']
        assert exe[start:start+n]==bodies[name]
        print('linked',name,n,elf.sha(bodies[name]))
    output=sp.check_output([tmp/'run'],input=stim)
    assert output==answers
    groups=Counter((json.loads(row)[0],int(ans)) for row,ans in zip(stim.splitlines(),output.splitlines(),strict=True))
    print('sealed cases',sum(groups.values()),sorted(groups.items()),elf.sha(output))
    for name in ('compact.hex','extended.hex','placement.json'):
        if sys.argv[1:]==['--record']:
            (q/name).write_bytes((tmp/name).read_bytes())
        assert (q/name).read_bytes()==(tmp/name).read_bytes()

with tempfile.TemporaryDirectory(dir='work') as t:
    compare(Path(t))
