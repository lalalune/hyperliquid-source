"""Check the object and tuple paths of the jailed_signers tracker."""
import json
import sys
from pathlib import Path
from trace import HERE, ITEMS, base, compare, resolve, sha

sys.path.insert(0,str(ITEMS/'RE-001-node115-staking-validator-set-json'))
from replay import frame, frames, referent

TRACK, VALUES = 0x1f0c9c0, 0x1f4a3a0
CASES = {
    TRACK: ('EpochTracker',6826,6435,0x1f0dd88,0x6425d10,0x2773e50),
    VALUES: ('EpochValues',3274,2981,0x1f4adb6,0x6426550,0x2773390),
}


def objects(label):
    folder = Path('work')/label/'release/deps'
    found = {}
    for path in base.objects(folder,'p05_json'):
        if label == 'p05b13' and b'Epoch' not in path.read_bytes():
            continue
        obj = base.Obj(path)
        for f in obj.funcs:
            for a,(name,size,other,*_) in CASES.items():
                if len(f[1]) == size:
                    if not (a not in found):
                        raise AssertionError()
                    found[a] = obj,f
                if label == 'p05b13' and len(f[1]) == other and name in f[0] and 'CSigner' in f[0]:
                    if not (name not in found):
                        raise AssertionError()
                    found[name] = obj,f
    return found


def verify(t):
    first,second = objects('p05a13'),objects('p05b13')
    programs = frames.read('artifacts/node/115/hl-node',{a:r[1] for a,r in CASES.items()})
    mapped = json.loads((HERE/'records.json').read_text())
    if not (mapped['target_sha256'] == base.SHA):
        raise AssertionError()
    row = mapped['visitors']['0x1d793e0']['native']['rows'][8]
    site = 0x1d793e0+row['call']
    if not (row['name'] == 'jailed_signers' and row['callee'] == TRACK):
        raise AssertionError()
    if not (t.read(site,5).hex() == row['raw'] and resolve(t,site+1) == TRACK):
        raise AssertionError()
    windows,details,pool = [],[],b''
    for a,(name,n,other,pc,table,method) in CASES.items():
        obj,f = second[a]
        pair = first[a]
        check,legacy = compare(t,a,(obj,f)),compare(t,a,pair)
        if not (check['result'] == legacy['result'] == 'qualified'):
            raise AssertionError()
        if not (pair[1][1] == f[1] and len(f[1]) == n == t.fde[a]-a):
            raise AssertionError()
        if not (a+1 not in t.fde and a-1 not in t.fde):
            raise AssertionError()
        rel = base.rows_for(f)
        if not ([(r['offset'],r['type'],r['addend']) for r in rel] == [(x,k,d) for x,k,_,d in pair[1][2]]):
            raise AssertionError()
        if not (name in check['symbol'] and 'BTreeSet<p05_json::User>' in check['symbol']):
            raise AssertionError()
        control = compare(t,a,second[name])
        if not (control['result'] == 'extent mismatch' and control['length'] == other):
            raise AssertionError()
        body = t.read(a,n)
        result = base.byte_progress.compare(f[1],body,rel)
        if not (not result['raw_equal'] and result['relocation_qualified']):
            raise AssertionError()
        unmasked = set(range(n)) - {r['offset']+i for r in rel for i in range(4)}
        for x in (min(unmasked),max(unmasked)):
            bad = body[:x]+bytes([body[x]^1])+body[x+1:]
            if not (not base.byte_progress.compare(f[1],bad,rel)['relocation_qualified']):
                raise AssertionError()
        if not (not base.byte_progress.compare(f[1],t.read(a+1,n),rel)['relocation_qualified']):
            raise AssertionError()
        if not (frame((obj,f)) == frame(pair) == programs[a]):
            raise AssertionError()
        if not (t.read(pc+1,1) == b'\x8d'):
            raise AssertionError()
        if not (resolve(t,pc+3) == table and t.rel[table+24] == method):
            raise AssertionError()
        msg = ('struct '+name).encode()
        literal = resolve(t,method+14)
        if not (t.read(literal,len(msg)) == msg != t.read(literal+1,len(msg))):
            raise AssertionError()
        if not (t.read(method+18,7) == b'\xba'+len(msg).to_bytes(4,'little')+b'\xff\xe0'):
            raise AssertionError()
        fields = []
        for off,k,s,d in f[2]:
            dest = resolve(t,a+off)-4-d
            sym = referent(obj,s)
            entry = [off,k,d,sym,hex(dest),hex(t.rel[dest]) if dest in t.rel else None]
            fields.append(entry)
        for off,dest,word in ([(0x4e4,VALUES,'EpochValues'),(0x712,VALUES,'EpochValues'),
                               (0x47a,0x1e2bb70,'SeqVisitor'),(0x9b6,0x1e2bb70,'SeqVisitor')]
                              if a == TRACK else [(0x2b5,0x2d672f0,'L1Map'),(0x506,0x2d672f0,'L1Map')]):
            entry, = [r for r in fields if r[0] == off]
            if not (entry[1:3] == [4,-4] and word in entry[3] and entry[4] == hex(dest)):
                raise AssertionError()
            if not (t.read(a+off-1,1) == b'\xe8' and resolve(t,a+off+1) != dest):
                raise AssertionError()
            if dest == VALUES:
                if not (entry[3] == base.demangle([second[VALUES][1][0]])[0]):
                    raise AssertionError()
            corrupt = bytearray(body)
            corrupt[off] ^= 1
            if not (base.byte_progress.compare(f[1],bytes(corrupt),rel)['relocation_qualified']):
                raise AssertionError()
            if not (int.from_bytes(corrupt[off:off+4],'little',signed=True)+a+off+4 != dest):
                raise AssertionError()
        details.append(dict(named=check,legacy=legacy,control=control,fields=fields,
                            comparison=result,frame=programs[a],
                            expected=[hex(pc),hex(table),hex(method),hex(literal),msg.decode()]))
        windows.append(dict(component='staking',dependency='vendored-crates',start=a,end=t.fde[a],
                            symbol='serde_json StrRead deserialize_struct '+name+' over a set (CStaking jailed_signers)',
                            raw_equal_bytes=result['raw_equal_bytes'],target_body_sha256=sha(body),
                            body_sha256=sha(f[1]),offset=len(pool),relocations=rel))
        pool += f[1]
        print(hex(a),n,result['raw_equal_bytes'],result['non_relocation_bytes'])
    return dict(target_sha256=base.SHA,crate='p05_json',windows=windows,details=details,
                windows_total=len(windows),bytes_total=len(pool),caller=hex(site),
                raw_equal_bytes=sum(w['raw_equal_bytes'] for w in windows)),pool


if __name__ == '__main__':
    if not __debug__:
        raise RuntimeError('requires assertions')
    doc,blob = verify(base.Target())
    for name,data in [('census.json',(json.dumps(doc,indent=1,sort_keys=True)+'\n').encode()),('bodies.bin',blob)]:
        if '--write' in sys.argv:
            (HERE/name).write_bytes(data)
        if not ((HERE/name).read_bytes() == data):
            raise AssertionError()
    base.HERE = HERE
    base.verify()
