"""RE-001. Resolve the broadcaster and disabled node sets in CStaking."""
import csv
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
PREV = Path('research/work-items/RE-001-node115-staking-validator-set-json')
sys.path.insert(0,str(PREV))
from replay import base, frame, frames, referent, resolve, sha

# seed, map, sequence access, User, NodeIp, User calls, NodeIp calls
BANDS = [
    ('low70',0x1e91e20,0x1d793e0,0x1d70370,0x1e32230,0x1e34300,
     (0x1e9238b,0x1d7a5bd),(0x1d703b5,0x1d7a962)),
    ('high70',0x4004910,0x3ef45b0,0x3eef9e0,0x3fbfd40,0x3fc25f0,
     (0x4004ea7,0x3ef5702),(0x3eefa25,0x3ef5a7d))]
SIZES = {0x1e32230:1207,0x1e34300:994,0x3fbfd40:1247,0x3fc25f0:1041}


def select(label):
    folder = Path('work/json5')/label/'x86_64-unknown-linux-gnu/release/deps'
    found = {}
    for path in base.objects(folder,'alt_state_decode'):
        obj = base.Obj(path)
        for f in obj.funcs:
            if not any(x in f[0] for x in ('CStaking','User','NodeIp')):
                continue
            name = base.demangle([f[0]])[0]
            if 'serde_json::read::StrRead' not in name:
                continue
            key = None
            if '::CStaking as ' in name:
                if '>::deserialize_struct::' in name:
                    key = 'seed'
                if '>::visit_map::' in name:
                    key = 'map'
            if 'BTreeSet' in name:
                if '>::next_element::' in name and name.endswith('::NodeIp>>'):
                    key = 'access'
                for item in ('NodeIp','User'):
                    if name.endswith('SeqVisitor<alt_state_decode::'+item+'>>'):
                        key = item
            if key:
                if not (key not in found):
                    raise AssertionError((key,name))
                found[key] = obj,f
    if not (set(found)=={'seed','map','access','User','NodeIp'}):
        raise AssertionError(found.keys())
    return found


def edges(t, found, item, a, parents, calls):
    out = []
    for (key, start), site in zip(parents,calls,strict=True):
        obj,f = found[key]
        unit,g = found[item]
        if not (start<=site<=t.fde[start]-5 and t.read(site,1)==b'\xe8'):
            raise AssertionError()
        if not (resolve(t,site+1)==a!=resolve(t,site+2)):
            raise AssertionError()
        (off,) = [x for x,k,s,d in f[2] if k==4 and d==-4 and (
            (obj is unit and (s['st_shndx'],s['st_value'])==(g[3],g[4])) or s.name==g[0])]
        if not (f[1][off-1]==0xe8):
            raise AssertionError()
        access = None
        if key=='access':
            if not (len(f[1])==t.fde[start]-start==131):
                raise AssertionError()
            masks = base.rows_for(f)
            result = base.byte_progress.compare(f[1],t.read(start,131),masks)
            access = dict(fields=masks,comparison=result)
        else:
            if not (len(f[1])!=t.fde[start]-start):
                raise AssertionError()
        out.append(dict(access=access,parent=hex(start),end=hex(t.fde[start]),site=hex(site),
                        instruction=t.read(site,5).hex(),source_site=off-1,
                        symbol=base.demangle([f[0]])[0],source_bytes=len(f[1]),
                        source_sha256=sha(f[1]),target_sha256=sha(t.read(start,t.fde[start]-start))))
    return out


def fields(t,a,obj,f):
    counts,bad,_ = base.operand_check(t,obj,f,a)
    if not (not bad and counts['function']==13):
        raise AssertionError()
    out, locations, methods = [], [], []
    for off,k,s,d in f[2]:
        b = resolve(t,a+off)-4-d
        row = dict(offset=off,kind=k,addend=d,target=hex(b))
        if k==2 and b in t.rel:
            n,line,col = struct.unpack('<QII',t.read(b+8,16))
            path = t.read(t.rel[b],n).decode().split('/')[-3:]
            if not (path[:2]==['serde_json','src']):
                raise AssertionError()
            row['location']=[path[-1],line,col]
            locations.append(row['location'])
        elif k==2:
            if not (t.read(b,24)==struct.pack('<QQQ',0,0,1)):
                raise AssertionError()
            method = t.rel[b+24]
            if not (t.fde[method]==method+25 and t.read(method+18,7).hex()=='ba0a000000ffe0'):
                raise AssertionError()
            literal = resolve(t,method+14)
            if not (t.read(literal,10)==b'a sequence'!=t.read(literal+1,10)):
                raise AssertionError()
            row['expected']=[hex(method),hex(literal)]
            methods.append(method)
        else:
            symbol = referent(obj,s)
            row['symbol']=symbol
            if k==9 and b in t.rel:
                if not (t.rel[b] in t.fde):
                    raise AssertionError()
                row['resolved']=hex(t.rel[b])
            elif k==9:
                if not (b==0x64dfb50 and symbol=='memcmp'):
                    raise AssertionError()
                if not (t.read(a+off-12,12).hex()=='ba14000000488d7c2448ff15'):
                    raise AssertionError()
            else:
                if not (k==4 and (b in t.fde or (b==0x63f0a50 and symbol=='_Unwind_Resume'))):
                    raise AssertionError()
        out.append(row)
    if not (len(methods)==1 and locations==[['read.rs',570,9],['de.rs',1750,17],['de.rs',1750,17]]):
        raise AssertionError()
    return out


def run(t,programs,inventory,suffix):
    windows,details,blob = [],[],b''
    for label,seed,map_va,access,user,node,uc,nc in BANDS:
        found = select(label+suffix)
        if not (inventory[seed]['proposal']=='staking'):
            raise AssertionError()
        for item,a,other,calls,parent in [('User',user,node,uc,('seed',seed)),
                                          ('NodeIp',node,user,nc,('access',access))]:
            obj,f = found[item]
            n = len(f[1])
            if not (SIZES[a]==n==t.fde[a]-a and a+1 not in t.fde and n!=SIZES[other]):
                raise AssertionError()
            row = inventory[a]
            if not (row['frontier']=='staking' and row['proposal']=='-' and row['status']=='open'):
                raise AssertionError()
            if not (set(row['sample'].split(','))=={hex(parent[1]),hex(map_va)} and row['referrers']=='2'):
                raise AssertionError()
            calls = edges(t,found,item,a,[parent,('map',map_va)],calls)
            target = t.read(a,n)
            rel = base.rows_for(f)
            result = base.byte_progress.compare(f[1],target,rel)
            if not (result['relocation_qualified'] and not result['raw_equal']):
                raise AssertionError()
            if not (frame((obj,f))==programs[a]):
                raise AssertionError()
            for x in [0,n//2,n-1]:
                if any(r['offset']<=x<r['offset']+4 for r in rel):
                    continue
                corrupt=target[:x]+bytes([target[x]^1])+target[x+1:]
                if not (not base.byte_progress.compare(f[1],corrupt,rel)['relocation_qualified']):
                    raise AssertionError()
            windows.append(dict(component='staking',dependency='vendored-crates',start=a,end=t.fde[a],
                symbol='serde_json StrRead deserialize_seq BTreeSet<'+item+'> from CStaking',
                raw_equal_bytes=result['raw_equal_bytes'],target_body_sha256=sha(target),
                body_sha256=sha(f[1]),offset=len(blob),relocations=rel))
            details.append(dict(symbol=base.demangle([f[0]])[0],calls=calls,comparison=result,
                                fields=fields(t,a,obj,f),frame=programs[a]))
            print(label,item,hex(a),n,result['raw_equal_bytes'],result['non_relocation_bytes'])
            blob += f[1]
    return dict(target_sha256=base.SHA,windows=windows,details=details,windows_total=len(windows),
                raw_equal_bytes=sum(w['raw_equal_bytes'] for w in windows),bytes_total=len(blob)),blob


if __name__=='__main__':
    t=base.Target()
    programs=frames.read('artifacts/node/115/hl-node',SIZES)
    with (PREV/'inventory.tsv').open() as stream:
        rows={int(r['start'],16):r for r in csv.DictReader(stream,delimiter='\t')}
    doc,blob=run(t,programs,rows,'')
    if not ((doc,blob)==run(t,programs,rows,'b')):
        raise AssertionError()
    if not (len({w['body_sha256'] for w in doc['windows']})==4):
        raise AssertionError()
    if not (sum(r['frontier']=='staking' for r in rows.values())>=4):
        raise AssertionError()
    for name,data in [('census.json',(json.dumps(doc,indent=1,sort_keys=True)+'\n').encode()),('bodies.bin',blob)]:
        path=HERE/name
        if '--write' in sys.argv:
            path.write_bytes(data)
        if not (path.read_bytes()==data):
            raise AssertionError()
    base.HERE=HERE
    base.verify()
