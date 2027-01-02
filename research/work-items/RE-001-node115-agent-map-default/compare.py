"""RE-001 #3929. Compare both AgentTracker readers and follow their map edges."""
from pathlib import Path
import csv
import json
import struct
import sys

HERE = Path(__file__).resolve().parent
ITEMS = Path('research/work-items')
OLD = ITEMS / 'RE-001-node115-seven-component-closure'
sys.path.insert(0, str(OLD))
from hip3 import base, resolve, sha

R, T, V, I, CORE = 0x315a860, 0x4a92560, 0x2f94e10, 0x2b6c660, 0x26eeb60
SIZES = {R:13730, T:13730, V:3055, I:411, CORE:1112}
FIELDS = 'user_to_main_agent user_to_extra_agents agent_to_user address_to_nonce_set user_to_pending_agent_removals'.split()
CALLS = [
    (0x2fd7260,0x2fd8722,R), (0x32caf70,0x32cb5c6,R),
    (0x4827e70,0x482938a,T), (0x49da420,0x49daa76,T),
    (R,0x315ba4b,V), (T,0x4a9374b,0x47e7620),
    (0x1ed1180,0x1ed1953,0x1e2e860), (0x1ed1180,0x1ed2a5b,0x1e2e860),
    (0x1e2e860,0x1e2e925,0x2b54560),
    (0x2b54560,0x2b546a7,I), (0x2b5e780,0x2b5e94c,I), (0x2b612e0,0x2b614ce,I),
    (I,I+101,0x2b41610), (I,I+394,CORE)]


def select(label):
    folder = Path('work') / label / 'x86_64-unknown-linux-gnu/release/deps'
    found = {}
    for p in base.objects(folder, 'alt_state_decode'):
        if b'NonceSet' not in p.read_bytes() and b'AgentTracker' not in p.read_bytes():
            continue
        obj = base.Obj(p)
        for f in obj.funcs:
            name = f[0]
            if 'AgentTracker' in name and 'any_inner' in name and len(f[1]) > 10000:
                a = R
            elif 'AgentTracker' in name and 'visit_seq' in name and len(f[1]) > 2800:
                a = V
            elif 'NonceSet' in name and 'insert_full' in name:
                a = CORE if 'IndexMapCore' in name else I
            else:
                continue
            if label.endswith('control') and a not in (R,V):
                continue
            if not (a not in found and len(f[1]) == SIZES[a]):
                raise AssertionError((hex(a),name,len(f[1])))
            found[a] = obj,f
    if not (set(found) == ({R,V} if label.endswith('control') else {R,V,I,CORE})):
        raise AssertionError()
    return found


def check_calls(t):
    out = []
    for a,site,b in CALLS:
        if not (a <= site <= t.fde[a]-5 and b in t.fde and b+1 not in t.fde):
            raise AssertionError()
        if not (t.read(site,1) == b'\xe8' and resolve(t,site+1) == b):
            raise AssertionError()
        if not (resolve(t,site+2) != b):
            raise AssertionError()
        out.append([hex(a),hex(t.fde[a]),hex(site),t.read(site,5).hex(),hex(b),hex(t.fde[b])])
    rows = {int(x['start'],16):x for x in csv.DictReader((OLD/'members.tsv').open(),delimiter='\t')}
    for a in (R,T,V,I,0x47e7620):
        if not (rows[a]['comparison']=='open'):
            raise AssertionError()
        if not (rows[a]['proposed']==('-' if a==I else 'l1-shared')):
            raise AssertionError()
        if not (int(rows[a]['end'],16)==t.fde[a]):
            raise AssertionError()
        if not (int(rows[a]['referrers'])==sum(b==a for _,_,b in CALLS)):
            raise AssertionError()
    return out


def relocs(fn):
    rows = base.rows_for(fn)
    for r in rows:
        if r['type']==22:
            r['relaxation']='gottpoff-ie-le'
    return rows


def check(t,a,pair):
    obj,f = pair
    src = f[1]
    n = len(src)
    if not (t.fde[a]-a == n == SIZES[a]):
        raise AssertionError()
    target = t.read(a,n)
    rows = relocs(f)
    checked = base.byte_progress.compare(src,target,rows)
    if not (checked['relocation_qualified'] and not checked['raw_equal']):
        raise AssertionError()
    counts,bad,text = base.operand_check(t,obj,f,a)
    if not (not bad):
        raise AssertionError(bad)
    if a in (R,T):
        if not (all(x.encode() in text for x in FIELDS) and counts['jump-table']==5):
            raise AssertionError()
    fields = {}
    for x,k,s,d in f[2]:
        if not (k in (2,4,9,22)):
            raise AssertionError()
        if k==22:
            name = base.demangle([s.name])[0]
            if not ('RandomState>::new::KEYS' in name):
                raise AssertionError()
            if not (a==V and x in (482,1181) and d==-4):
                raise AssertionError()
            if not (struct.unpack('<i',target[x:x+4])[0]==-1104):
                raise AssertionError()
            damaged = bytearray(target)
            damaged[x-1] ^= 1
            try:
                base.byte_progress.compare(src,damaged,rows)
            except ValueError as exc:
                if not ('Relaxation bytes' in str(exc)):
                    raise AssertionError()
            else:
                raise AssertionError('changed register accepted')
            fields[x]=['tls',src[x-3:x+4].hex(),target[x-3:x+4].hex()]
        else:
            b = resolve(t,a+x)
            if k==9:
                if not (d==-4):
                    raise AssertionError()
                fields[x]=['got',hex(b),hex(t.rel[b]) if b in t.rel else s.name]
            elif k==4:
                if not (d==-4 and (b in t.fde or (b==0x63f0a50 and s.name=='_Unwind_Resume'))):
                    raise AssertionError()
                fields[x]=['branch',hex(b)]
            else:
                fields[x]=['pc32',hex(b)]
    if not (sum(k==22 for _,k,_,_ in f[2])==(2 if a==V else 0)):
        raise AssertionError()
    masked={x+i for x,k,s,d in f[2] for i in range(4)}
    for off in (0,max(set(range(n))-masked)):
        damaged = bytearray(target)
        damaged[off] ^= 1
        if not (not base.byte_progress.compare(src,damaged,rows)['relocation_qualified']):
            raise AssertionError()
    if not (src!=t.read(a+1,n)):
        raise AssertionError()
    record=dict(start=hex(a),end=hex(t.fde[a]),source_sha256=sha(src),target_sha256=sha(target),
                symbol=base.demangle([f[0]])[0],fields=fields,counts=dict(counts),**checked)
    print(hex(a),n,checked['raw_equal_bytes'],checked['non_relocation_bytes'],flush=True)
    return record


def build(t,label):
    selected = select(label)
    obj,reader = selected[R]
    if not (selected[V][0] is obj):
        raise AssertionError()
    for x,size,dest in [(4588,3055,V),(8693,1194,0x3029af0),(12350,1194,0x3029af0)]:
        (s,)=[s for off,k,s,d in reader[2] if off==x and k==4 and d==-4]
        (g,)=[g for g in obj.funcs if g[3]==s['st_shndx'] and g[4]==s['st_value']]
        if not (len(g[1])==size and resolve(t,R+x)==dest):
            raise AssertionError()
        if dest==V:
            if not (g==selected[V][1]):
                raise AssertionError()
        else:
            if not ('drop_in_place' in g[0] and 'AgentTracker' in g[0] and t.fde[dest]-dest==1275):
                raise AssertionError()
    if not (any(x==395 and k==4 and s.name==selected[CORE][1][0] for x,k,s,d in selected[I][1][2])):
        raise AssertionError()
    if not (t.fde[0x47e7620]-0x47e7620==3026):
        raise AssertionError()
    selected[T]=selected[R]
    results = {hex(a):check(t,a,selected[a]) for a in SIZES}
    windows = []
    pool = bytearray()
    for a in (I,V,R):
        f = selected[a][1]
        r = results[hex(a)]
        windows.append(dict(start=a,end=t.fde[a],body_sha256=sha(f[1]),offset=len(pool),
            target_body_sha256=r['target_sha256'],raw_equal_bytes=r['raw_equal_bytes'],
            component='l1-shared',dependency='vendored-crates' if a==I else None,
            symbol={I:'indexmap 2.7.1 insert_full for Address and NonceSet',
                    V:'AgentTracker visit_seq over MessagePack byte sequence',
                    R:'AgentTracker MessagePack reader with default IndexMap fields'}[a],
            relocations=relocs(f)))
        pool.extend(f[1])
    return results,windows,bytes(pool)


def main():
    t=base.Target()
    calls=check_calls(t)
    control={}
    for a,(_,fn) in select('tracker3-control').items():
        r=base.byte_progress.compare(fn[1],t.read(a,len(fn[1])),relocs(fn))
        diff=r['non_relocation_difference_offsets']
        if not (diff==({R:[8085,8088],V:[1385,1401,1435,1469,2075,2089]}[a])):
            raise AssertionError(diff)
        control[hex(a)]=dict(source_sha256=sha(fn[1]),differences=diff,
            bytes_at_differences=[[fn[1][x],t.read(a+x,1)[0]] for x in diff])
    data=build(t,'tracker3-repeat')
    if not (data==build(t,'tracker3-second')):
        raise AssertionError()
    results,windows,pool=data
    doc=dict(target_sha256=base.SHA,windows=windows,windows_total=len(windows),
        bytes_total=len(pool),raw_equal_bytes=sum(w['raw_equal_bytes'] for w in windows),
        control=control,calls=calls,comparisons=results)
    for name,blob in [('bodies.bin',pool),('census.json',(json.dumps(doc,indent=1,sort_keys=True)+'\n').encode())]:
        path=HERE/name
        if '--write' in sys.argv:
            path.write_bytes(blob)
        if not (path.read_bytes()==blob):
            raise AssertionError()
    base.HERE=HERE
    base.verify()


if __name__=='__main__':
    main()
