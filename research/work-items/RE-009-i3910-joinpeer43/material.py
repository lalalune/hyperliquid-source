"""Extract the typed compiler inputs for the omitted checkpoint calls."""
from collections import defaultdict
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from io import BytesIO
import json
import re
import sys
from elftools.elf.elffile import ELFFile

HERE=Path(__file__).resolve().parent
Y=Path('research/work-items/RE-009-i3910-rayon41')
sys.path.insert(0,str(Y))
import compiler
import objects
from compiler import require,clean
import outside
from predict import match,relaxed,runtime,refs,operand

MODEL='no-bulk-twin-cgu8-controller'
ROLES={
    (0,983):'injected',(0,479):'cold_job',(0,611):'cross_job',(0,549):'right',
    (0,302):'inline',(0,160):'stack_injected',(0,137):'result',
    (2,964):'local',(2,164):'controller',(2,427):'cross',(2,188):'cross_drop',(2,160):'stack_local',
    (4,393):'cold',(4,192):'cold_drop',
}
ARCS=[
    ('controller',81,'local'),('controller',124,'cold'),('controller',160,'cross'),
    ('cold',86,'cold_job'),('cold',375,'cold_drop'),('cross',116,'cross_job'),('cross',409,'cross_drop'),
    ('cold_job',97,'injected'),('cross_job',94,'injected'),
    ('injected',264,'right'),('local',264,'right'),('injected',750,'inline'),('local',731,'inline'),
    ('injected',965,'stack_injected'),('local',946,'stack_local'),('inline',284,'result')
]
SHARED=[('injected',499),('local',496),('inline',100),('right',118)]
FRONTS=[('injected',965,'stack'),('local',946,'stack'),('inline',284,'result')]


def digest(data):
    return sha256(data).hexdigest()


def canon(d):
    return (json.dumps(d,indent=1,sort_keys=True)+'\n').encode()


def persist(name,value,save=False):
    raw=canon(value)
    p=HERE/name
    if save:
        p.write_bytes(raw)
    require(p.read_bytes()==raw,'changed '+name)
    print('PASS',name,digest(raw))


def sources():
    nodes=json.loads((Y/'objects.json').read_bytes())
    compiler.verify(nodes)
    return nodes


def elfs(directory):
    for path in sorted((directory/'root').glob('*.o')):
        unit=int(re.search(r'-cgu\.(\d+)\.rcgu\.o$',path.name).group(1))
        raw=path.read_bytes()
        e=ELFFile(BytesIO(raw))
        require((e['e_type'],e['e_machine'])==('ET_REL','EM_X86_64'),'wrong object')
        yield unit,e,digest(raw)


def functions(e):
    for s in e.get_section_by_name('.symtab').iter_symbols():
        n=s['st_shndx']
        if type(n)==int and s['st_info']['type']=='STT_FUNC':
            yield s,e.get_section(n)


def scrub(name):
    return clean(name).removeprefix('.text.').removeprefix('unlikely.')


def field(rec,k):
    x,=[f for f in rec['fields']if f[0]==k]
    return x


def check_graph(bank):
    require(sorted(bank)==sorted(ROLES.values()),'8-unit role set')
    for (unit,size),name in ROLES.items():
        node=bank[name]
        require(node['unit']==unit and len(bytes.fromhex(node['body']))==size and
                node['symbol'].startswith('_R')and 'rayon_user_rows' in node['symbol'] and
                node['flags']==6,'function section '+name)
    for a,k,b in ARCS:
        _,n,kind,add=field(bank[a],k)
        require(scrub(n)==bank[b]['symbol'] and add==-4 and kind==(2 if k in (86,116,264)else 4),
                'bad compiler edge '+a+'+'+str(k))
        if n.startswith('.text.'):
            require(bank[a]['unit']==bank[b]['unit'] and bank[b]['binding'][0]=='STB_LOCAL','section edge')
    require(len({field(bank[a],k)[1] for a,k in SHARED})==1,'distinct bridge')
    require(bank['stack_local']['symbol']==bank['stack_injected']['symbol'] and
            bank['stack_local']['unit']!=bank['stack_injected']['unit'],'two local copies')
    require(bank['result']['binding']==['STB_GLOBAL','STV_HIDDEN'],'result visibility')
    prior=sources()
    for a,_,k in FRONTS:
        obj=bank[k+'_'+a if k=='stack'else k]
        require(obj['body']==prior[k]['body'] and obj['fields']==prior[k]['fields'] and
                obj['lsda']==prior[k]['lsda'],'wrong cleanup')


def compile_bank(work):
    bank={}
    for unit,e,_ in elfs(work/MODEL):
        for s,z in functions(e):
            key=ROLES.get((unit,s['st_size']))
            token='10VisitError' if key=='result' else '6launch0E'
            if key is None or token not in s.name or '10rayon_core'not in s.name:
                continue
            require(key not in bank,'duplicate role '+key)
            obj=objects.get(e,s)
            obj['symbol']=clean(obj['symbol'])
            obj['fields']=[[off,clean(name),kind,add]for off,name,kind,add in obj['fields']]
            bank[key]=dict(group='controller',unit=unit,section=s['st_shndx'],flags=z['sh_flags'],
                           binding=[s['st_info']['bind'],s['st_other']['visibility']],**obj)
    check_graph(bank)
    return bank


def archive(work):
    base=sources()
    index={}
    for folder in sorted(work.iterdir()):
        if not (folder/'root').is_dir()or folder.name=='direct-failure':
            continue
        hashes={}
        rows=[]
        for unit,e,h in elfs(folder):
            hashes[str(unit)]=h
            for s,z in functions(e):
                if '10rayon_core'not in s.name:continue
                if '3job' not in s.name and '12join_context'not in s.name:continue
                owners=[k for k in ('launch','second','another','bulk')if k+'0E'in s.name]
                role=None
                for k in ('stack','result','join'):
                    if z.data().hex()==base[k]['body']:
                        role=k
                if role is None:
                    if not owners:continue
                    if s.name.startswith('_RNCINvNt')and '4join12join_context' in s.name:role='different_join'
                    elif '10run_inline' in s.name:role='run_inline'
                    elif 'drop_in_place' in s.name and '6call_b' in s.name and '8StackJob'in s.name:role='different_stack'
                    else:continue
                rel=objects.refs(e,z.name)
                links=[]
                for k,target,kind,add in rel:
                    if kind==4 and 'drop_in_place'in target and 'rayon_core'in target:
                        t=e.get_section_by_name(target)
                        links.append([k,len(t.data()) if t else None,digest(t.data()) if t else 'named symbol'])
                rows.append(dict(role=role,unit=unit,size=s['st_size'],owners=owners,sha=digest(z.data()),
                                 section=s['st_shndx'],bind=s['st_info']['bind'],calls=links))
        index[folder.name]=dict(objects=hashes,rows=sorted(rows,key=lambda r:(r['unit'],r['section'])))
    return index


def main():
    work=Path(sys.argv[1])
    save=sys.argv[2:]==['--record']
    with TemporaryDirectory(dir=work) as folder:
        (Path(folder)/'joins').symlink_to((work/'baseline/root').resolve(),target_is_directory=True)
        base=compiler.select(Path(folder))
        require(compiler.normalized(base)==compiler.normalized(sources()),'historical model mismatch')
        print('PASS baseline',len(base),'sections including the original typed relocation graph')
    result=compile_bank(work)
    if save:
        persist('bank.json',result,True)
        persist('trials.json',archive(work),True)
    else:
        old=json.loads((HERE/'bank.json').read_bytes())
        require(compiler.normalized(old)==compiler.normalized(result),'typed build changed')
        history=json.loads((HERE/'trials.json').read_bytes())
        new=archive(work)
        require(new.keys()==history.keys() and all(row['rows']==history[k]['rows']for k,row in new.items()),
                'trial schedules changed')
        print('PASS',len(result),'roles',len(history),'builds with matching sizes, roles and references')


if __name__=='__main__':
    main()
