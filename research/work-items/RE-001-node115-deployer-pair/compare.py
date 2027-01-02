"""RE-001 #3929. Test the nested User hypothesis at two inbound edges per helper."""
import json
import struct
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = Path.cwd()
ITEMS = ROOT / 'research/work-items'
OLD = ITEMS / 'RE-001-node115-seven-component-closure'
sys.path.insert(0, str(OLD))
import hip3
from hip3 import base, sha, resolve
import frames

OUTCOME = [(0x27ad260, 0x27ad3b4), (0x373f550, 0x373f6a5), (0x597c960, 0x597caa4)]
ERROR = b'failed to fill whole buffer'


def select(folder, key, size, match):
    hits = []
    for p in base.objects(folder, 'alt_state_decode'):
        if key not in p.read_bytes():
            continue
        obj = base.Obj(p)
        hits.extend((obj, f) for f in obj.funcs if len(f[1]) == size and match(f[0]))
    (pair,) = hits
    return pair


def inbound(t, i):
    a, site = OUTCOME[i]
    h = hip3.CHAINS[i][-1]
    name = resolve(t, site - 4)
    if not (t.read(site - 7, 3) == bytes.fromhex('488d15')):
        raise AssertionError()
    if not (t.read(site - 34, 5) == bytes.fromhex('b90f000000')):
        raise AssertionError()
    if not (t.read(name, 15) == b'OutcomeDeployer' and t.read(name + 1, 15) != b'OutcomeDeployer'):
        raise AssertionError()
    if not (a < site < t.fde[a] - 5 and t.read(site, 1) == b'\xe8' and resolve(t, site + 1) == h):
        raise AssertionError()
    return dict(start=hex(a), end=hex(t.fde[a]), call=hex(site), name=hex(name),
                raw=t.read(site - 34, 39).hex())


def targets(t, h, obj, f):
    if not (len(f[1]) == t.fde[h] - h == 1008):
        raise AssertionError()
    if not ([(x, k, a) for x,k,s,a in f[2]] == [
        (116,4,-4),(399,2,-4),(454,2,-4),(502,2,-4),(531,2,-4),(834,4,-4)]):
        raise AssertionError()
    dest = {x:resolve(t, h+x) for x,k,s,a in f[2]}
    any_inner, visit = dest[116], dest[834]
    if not (t.fde[any_inner] - any_inner == 2078 and t.fde[visit] - visit == 114):
        raise AssertionError()
    if not (visit+1 not in t.fde and t.read(h+115,1) == t.read(h+833,1) == b'\xe8'):
        raise AssertionError()
    names = base.demangle([f[2][j][2].name for j in (0,5)])
    if not ('any_inner::<alt_state_decode::HexBytes>' in names[0]):
        raise AssertionError()
    if not ('Address as ' in names[1] and 'visit_i8' in names[1]):
        raise AssertionError()
    if not (dest[399] == dest[454] == dest[531]):
        raise AssertionError()
    for j in (1,2,4):
        sec, offset, length = obj.referent(f[2][j][2],0)
        if not (length == 24):
            raise AssertionError()
        k, sym, delta = obj.relocs[sec][offset]
        if not (k == 1):
            raise AssertionError()
        si, off, _ = obj.referent(sym,delta)
        blob = obj.bytes(sec)[offset+8:offset+length]
        if not (blob == t.read(dest[399]+8,16) == struct.pack('<QQ',27,37)):
            raise AssertionError()
        if not (obj.bytes(si)[off:off+27] == t.read(t.rel[dest[399]],27) == ERROR):
            raise AssertionError()
    sec, offset, _ = obj.referent(f[2][3][2],0)
    if not (offset == 0 and len(obj.relocs[sec]) == 18):
        raise AssertionError()
    table = []
    for x,(kind,s,addend) in sorted(obj.relocs[sec].items()):
        if not (x == 4*len(table) and kind == 2 and s['st_shndx'] == f[3]):
            raise AssertionError()
        label = addend + s['st_value'] - x - f[4]
        value = struct.unpack('<i',t.read(dest[502]+x,4))[0]
        if not (0 <= label < 1008 and label == dest[502]+value-h):
            raise AssertionError()
        table.append(label)
    if not (t.read(visit+32,3) == bytes.fromhex('488d05')):
        raise AssertionError()
    v = resolve(t,visit+35)
    if not (t.read(v,24) == struct.pack('<QQQ',0,0,1)):
        raise AssertionError()
    method = t.rel[v+24]
    if not (t.fde[method] == method+25 and t.read(method+11,3) == bytes.fromhex('488d35')):
        raise AssertionError()
    text = resolve(t,method+14)
    if not (t.read(method+18,7) == bytes.fromhex('ba14000000ffe0')):
        raise AssertionError()
    if not (t.read(text,20) == b'tuple struct Address' and t.read(text+1,20) != b'tuple struct Address'):
        raise AssertionError()
    if not (v+23 not in t.rel and v+25 not in t.rel):
        raise AssertionError()
    masked = base.rows_for(f)
    body = t.read(h,1008)
    def accepted(candidate):
        return base.byte_progress.compare(f[1],candidate,masked)['relocation_qualified']
    if not (accepted(body) and not accepted(t.read(h+1,1008))):
        raise AssertionError()
    for x in [0,115,116,119,120,398,403,501,506,833,834,837,838,1007]:
        flip = bytearray(body)
        flip[x] ^= 1
        if not (accepted(flip) == (x in (116,119,834,837))):
            raise AssertionError()
    return dict(destinations={str(x):hex(a) for x,a in dest.items()}, calls=names,
                message=hex(t.rel[dest[399]]), table_offsets=table, vtable=hex(v),
                method=hex(method), text=hex(text), raw_diffs=[i for i,(a,b) in
                enumerate(zip(f[1],body)) if a!=b])


def linked(path):
    wanted = {}
    for line in subprocess.check_output(['nm','-S','-C',path],text=True).splitlines():
        if 'deserialize_newtype_struct::<<alt_state_decode::dex::Hip3Deployer as ' in line:
            key = 'helper'
        elif 'Hip3Deployer as serde_core::de::Deserialize>::deserialize::<&mut rmp_serde::' in line:
            key = 'reader'
        elif 'Address as serde_core::de::Deserialize>::deserialize::__Visitor as ' in line and '::visit_i8::' in line:
            key = 'visit'
        else:
            continue
        if not (key not in wanted):
            raise AssertionError()
        wanted[key] = tuple(int(x,16) for x in line.split()[:2])
    if not (set(wanted) == {'helper','reader','visit'}):
        raise AssertionError()
    rows = frames.read(path, dict(wanted.values()))
    return {key:rows[a] for key,(a,n) in wanted.items()}


def compare(t, label, indices):
    folder = ROOT / 'work/deployer' / label / 'target/release'
    deps = folder/'deps'
    helper = select(deps,b'Hip3Deployer',1008,lambda n:'Hip3Deployer' in n and 'deserialize_newtype_struct' in n)
    if label == 'a':
        # Same-object HexBytes monomorphization, recorded as a failed comparison.
        obj, fn = helper
        (hex_fn,) = [g for g in obj.funcs if g[0] == fn[2][0][2].name]
        if not (len(hex_fn[1]) == 2083):
            raise AssertionError()
    reader = select(deps,b'Hip3Deployer',17,lambda n:'Hip3Deployer' in n)
    if not (reader[1][2][-1][2].name == helper[1][0]):
        raise AssertionError()
    symbol = helper[1][2][-1][2].name
    visitor = select(deps,symbol.encode(),114,lambda n:n==symbol)
    comparisons = hip3.run(t,deps,[hip3.CHAINS[i] for i in indices])
    built = linked(folder/'alt_state_decode_bin')
    for i,r in zip(indices,comparisons):
        h = hip3.CHAINS[i][-1]
        r['map'] = inbound(t,i)
        if label != 'mid':
            obj, fn = helper
            (callee,) = [g for g in obj.funcs if g[0] == fn[2][0][2].name]
            r['hex_reader'] = hip3.compare(t,resolve(t,h+116),(obj,callee))
            if not (r['hex_reader']['result']=='extent mismatch'):
                raise AssertionError()
        r['operands'] = targets(t,h,*helper)
        visit = int(r['operands']['destinations']['834'],16)
        r['visit'] = hip3.compare(t,visit,visitor)
        for k in ('reader','helper','visit'):
            if not (r[k]['result']=='qualified'):
                raise AssertionError(r[k])
    return comparisons, built, (reader,helper,visitor)


def outcome(t, helper):
    folder = ROOT/'work/outcome-a/x86_64-unknown-linux-gnu/release/deps'
    other = select(folder,b'OutcomeDeployer',1008,lambda n:
                   'OutcomeDeployer' in n and 'deserialize_newtype_struct' in n)
    caller = select(folder,b'OutcomeDeployer',1386,lambda n:
                    '15OutcomeDeployer' in n and 'visit_map' in n)
    record = hip3.compare(t,OUTCOME[0][0],caller)
    if not (record['result']=='qualified'):
        raise AssertionError()
    (sym,) = [s for x,k,s,ad in caller[1][2] if x==341 and k==4 and ad==-4]
    # LLVM may alias the ColdHardVoter and OutcomeDeployer specializations.
    if not (sym.name == other[1][0] or 'ColdHardVoter' in sym.name):
        raise AssertionError()
    if not (other[1][1] == helper[1][1]):
        raise AssertionError()
    if not (targets(t,hip3.CHAINS[0][-1],*other) == targets(t,hip3.CHAINS[0][-1],*helper)):
        raise AssertionError()
    return dict(caller=record, symbol=base.demangle([sym.name])[0],
                helper=hip3.compare(t,hip3.CHAINS[0][-1],other))


def main():
    t = base.Target()
    first, cfa, pairs = compare(t,'a',[0,2])
    repeat, cfa2, _ = compare(t,'b',[0,2])
    if not (first == repeat and cfa == cfa2):
        raise AssertionError()
    print('two batch 9 builds agree',flush=True)
    middle, cfam, _ = compare(t,'mid',[1])
    rows = [first[0],middle[0],first[1]]
    observed = frames.read(ROOT/'artifacts/node/115/hl-node',
        {int(r[k]['start'],16):r[k]['length'] for r in rows for k in ('reader','helper','visit')})
    for r,source in zip(rows,[cfa,cfam,cfa]):
        for k in ('reader','helper','visit'):
            addr = int(r[k]['start'],16)
            if not (observed[addr] == source[k]):
                raise AssertionError((hex(addr),source[k],observed[addr]))
            print(hex(addr),r[k]['raw_equal_bytes'],r[k]['length']-r[k]['relocation_bytes'],flush=True)
    if not (len({r['operands']['destinations']['116'] for r in rows})==3):
        raise AssertionError()
    other = outcome(t,pairs[1])
    # A single low-band representative for each compiled body.
    windows = []
    pool = bytearray()
    for role,pair in zip(('helper','reader'),(pairs[1],pairs[0])):
        record = rows[0][role]
        fn = pair[1]
        label = ('rmp-serde 1.3.0 deserialize_newtype_struct for the shared Hip3Deployer / OutcomeDeployer nested User visitor'
                 if role=='helper' else 'Hip3Deployer(User) MessagePack read via shared nested visitor')
        windows.append(dict(component='dex-registry',dependency='vendored-crates' if role=='helper' else None,
            symbol=label,start=int(record['start'],16),end=int(record['end'],16),offset=len(pool),
            body_sha256=sha(fn[1]),target_body_sha256=record['target_sha256'],
            raw_equal_bytes=record['raw_equal_bytes'],relocations=base.rows_for(fn)))
        pool.extend(fn[1])
    doc = dict(target_sha256=base.SHA,windows=windows,windows_total=len(windows),
               bytes_total=len(pool),raw_equal_bytes=sum(w['raw_equal_bytes'] for w in windows),
               comparisons=rows, outcome=other, unwind={hex(a):r for a,r in observed.items()},
               visit_relocations=base.rows_for(pairs[2][1]))
    for name,content in [('census.json',(json.dumps(doc,indent=2,sort_keys=True)+'\n').encode()),
                         ('bodies.bin',bytes(pool))]:
        path = HERE/name
        if '--write' in sys.argv:
            path.write_bytes(content)
        if not (path.read_bytes()==content):
            raise AssertionError()
    base.HERE = HERE
    base.verify()
    print('shared helper and DEX shim verified')


if __name__ == '__main__':
    main()
