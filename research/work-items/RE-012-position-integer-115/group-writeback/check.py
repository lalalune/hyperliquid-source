from pathlib import Path
from itertools import product
import sys,json
sys.dont_write_bytecode=True
here=Path(__file__).resolve().parent
sys.path.insert(0,str(here.parent/'grouped-flat'))
from check import elf,records,src,digest,sha256,run,TemporaryDirectory
base=Path('src/node115-base/src/l1_map.rs')
def verify(packet,unit,deps,inputs,answers,changes):
    data=''.join(inputs).encode()
    for path in [base,*deps.values(),unit,packet/'driver.rs']:
        print(path.name,sha256(path.read_bytes()).hexdigest())
    print(len(inputs),sha256(data).hexdigest(),sha256(str(answers).encode()).hexdigest())
    with TemporaryDirectory() as tmp:
        out=Path(tmp)
        for opt in (0,3):
            flags=['rustc','-Copt-level='+str(opt),'-L',tmp]
            def build(name,path):
                lib=out/f'lib{name}.rlib'
                edition='2024' if name=='l1_map' else '2021'
                run(flags+['--edition='+edition,'--crate-type=rlib','--crate-name',name,path,'-o',lib])
                return ['--extern',f'{name}={lib}']
            for name,path in dict(l1_map=base,**deps).items():
                flags+=build(name,path)
            for old,new in [('', '')]+(changes if opt else []):
                code=unit.read_text(encoding="utf-8")
                assert not old or code.count(old)==1,old
                f=out/unit.name
                f.write_text(code.replace(old,new), encoding="utf-8")
                run(flags+build(unit.stem,f)+['--edition=2021',packet/'driver.rs','-o',out/'driver'])
                actual=run([out/'driver'],input=data).decode().splitlines()
                diff=[i for i,(x,y) in enumerate(zip(actual,answers,strict=True)) if x!=y]
                print(json.dumps(dict(opt=opt,mutation=[old,new],cases=len(answers),differences=len(diff))))
                if not old and diff:
                    i=diff[0]
                    raise ValueError((inputs[i],actual[i],answers[i]))
                assert bool(old)==bool(diff)
if __name__=='__main__':
    ext=[(0x2db67b0,0x2db6b93),(0x24226c0,0x24227d7),(0x24bfa00,0x24bfb0f),
         (0x24c5280,0x24c53a1),(0x26dd760,0x26dd867)]
    records(ext+[(0x2c7fd80,0x2c80666),(0x2c65980,0x2c66554)],[(0x64e5ee0,0x57ff2d0)],
            [(0x2c7fd94,0x2c7fe8a),(0x2c7ffd8,0x2c80041),(0x2c7fee7,0x2c7fef4),
             (0x2c7ff2b,0x2c7ff33),(0x2c80121,0x2c8013b)]+ext)
    for a,b in ext:
        print(json.dumps(dict(va=hex(a),size=b-a,target=digest,target_body=sha256(elf[a-4096:b-4096]).hexdigest())))
    inputs,answers=[],[]
    S=1<<63
    for tree,n,shift,g,v in product([0,1],[0,1,2,31,32,33,63,64,65],[0,3],[0,1,2,63,128,129,(2*S-1)//10000],[-S,0,S-1]):
        rows=[(2*i,-i-35) for i in range(n)]
        data=dict(rows)
        if shift and n>1:rows=rows[-1:]+rows[:-1]
        key=g*10000
        queries=[(key,0,0,S),(key,256,1,S),(key,0,1,S),(key,0,-S,v),
                 (min(2*S-1,key+9999),0,2,S),(9999,0,1,779),(10000,0,1,-45)]
        fields=[tree,n,shift,*[x for r in rows for x in r],len(queries)]
        out=''
        for k,tag,q,w in queries:
            fields.extend([k,tag,q,w])
            group=(k*0x346dc5d63886594b)>>75
            if not q:result='Ok(None)'
            elif tag:result='Ok(Some(0))'
            else:
                if tree and len(data)<32:tree=0
                if group not in data:
                    if len(data)>=64:tree=1
                    out+=f'M{group}/1 '
                    if w!=S:data[group]=w
                result=f'Ok(Some({data[group]}))' if group in data else 'Err(())'
            out+=f'{result} {tree} '
        inputs.append(' '.join(map(str,fields))+'\n')
        answers.append(out+str(sorted(data.items())))
    print(answers[0],answers[-1][:160].rstrip())
    verify(here,src/'group_cache.rs',{},inputs,answers,[
        ('16..24','8..16'),('position[..4] != [0; 4]','position[0] != 0'),
        ('10_000','9_999'),('group, true','group, false'),('Some(*value)','Some(0)'),
        ('row.insert(miss(self.address, group, true)?)','row.insert(0)')])
