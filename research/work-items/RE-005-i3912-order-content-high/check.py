"""RE-005 #3912. Static high-address OrderAction reader comparison."""
import argparse
from collections import Counter
import json
from pathlib import Path
import sys

BASE = Path.cwd() / 'research/work-items'
HERE = Path(__file__).resolve().parent
PRIOR = BASE/'RE-005-action-order-2026bb0'
sys.path.insert(0, str(PRIOR))
from order import (find, inspect_body, require, rust, uw, referents, compare, digest, R,
                   PATTERN, demangle, encode, definition, exports, KEYS, LABEL)
from vaults_registry_i3925 import load, upsert_windows

A = 0x571e250
B = A + 5350
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
ref = json.loads((PRIOR/'comparison.json').read_bytes())
src = ref['sources'][1]
fields = src['relocations']
body = (PRIOR/'bodies.bin').read_bytes()[4136:9486]


def build(root, im, node):
    objects, found = find(root)
    u, i, name, code = found[R]
    ob = objects[u]
    require(code == body and name == src['symbol'], 'symbol')
    frame = inspect_body(ob, i, 0, len(code), A, im, node)
    pc = referents.extract(root, 't', helpers={(u,i):A}, helpers_by_va={A:dict(code=code.hex())}, pattern=PATTERN)[A]
    for r in pc.values():
        if r['kind']=='location':
            r['raw'] = '00'*16 + r['raw'][32:]
    require(json.loads(encode(pc)) == ref['pc32'][str(R)], 'PC32')
    objects.extend(uw.Object(p.read_bytes()) for p in sorted((root/"t"/rust.TRIPLE/"release/deps").glob("deps_content_bin-*.rcgu.o.rcgu.o")) if not p.match(PATTERN))
    index = exports(objects)
    helpers = {}
    symbols = {}
    for (t, (k, s, a)), f, desc in zip(sorted(ob.relocations(i).items()), fields, src['refers'], strict=True):
        require(f == dict(offset=t, kind=k, width=4, addend=a), 'mask')
        if k in (4,9):
            name = ob.symbol(s) or ob.section_name(ob.syms[s][2]).removeprefix('.text.')
            label = demangle(name).split('.llvm.')[0]
            expected = desc[1]
            if 'MapDeserializer<' in expected and 'drop_in_place' in expected:
                require(label in (expected, expected.replace('serde_json::error::Error','rmp_serde::decode::Error')), 'drop alias')
                label = 'core::ptr::drop_in_place::<MapDeserializer> (shared error layouts)'
            else:
                require(label==expected,'symbol '+label)
            symbols[t]=label
        if k != 4 and not (k==2 and pc[t]['kind']=='function'):
            continue
        h = im.operand(A,t)
        if not ob.syms[s][2] and not index[ob.symbol(s)]:
            require(h == 0x63f0a50 and ob.symbol(s)=='_Unwind_Resume','external')
            continue
        key = definition(ob,s,index)
        obj, j, v, n = key
        data, mask = obj.body(j,v,n)
        other = im.body(h)
        row = dict(size=n, target_size=len(other), sha256=digest(data), target_sha256=digest(other))
        if len(other)==n:
            rel = [dict(offset=x,width=w,kind=obj.relocations(j)[v+x][0],addend=obj.relocations(j)[v+x][2]) for x,w in mask]
            stats = compare(data,other,rel)
            row['qualified'] = stats['relocation_qualified']
            row.update(raw=stats["raw_equal_bytes"], fixed=stats["equal_non_relocation_bytes"], fields=rel)
        require(helpers.setdefault(h,row)==row, 'split helper')
    return dict(frame=frame,helpers=helpers,symbols=symbols)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('first', type=Path)
    parser.add_argument('second', type=Path)
    parser.add_argument('optional', type=Path)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--record', action='store_true')
    mode.add_argument('--register', action='store_true')
    args = parser.parse_args()
    im = rust.Image(rust.NODE.read_bytes())
    node = uw.Image(im.data, uw.TARGET_NAMES)
    require(digest(im.data) == ref['target_sha256'] == SHA, 'node #115')
    require(digest(body) == src['source_body_sha256'] and src['source_offset']==4136, 'prior slice')
    print('Linux x86-64 node #115', SHA)
    record = build(args.first, im, node)
    require(record == build(args.second, im, node), 'repeat')
    control = find(args.optional)[1][R][3]
    require(len(control)==5306, 'optional')
    print('optional vector', len(control), digest(control))
    frame = record['frame']
    require((frame['size'],frame['raw'],frame['fixed'])==(5350,5022,4970), 'parent')
    print(hex(A), hex(B), frame['raw'], 'raw', frame['fixed'], 'fixed',
          len(bytes.fromhex(frame['placed_fde'])), 'FDE', len(bytes.fromhex(frame['lsda'])), 'LSDA')
    for site in (0x4d8c79e, 0x51755a4):
        require(im.at(site,1)==b'\xe8' and im.operand(site,1)==A,'inbound')
        print('incoming',hex(site))
    data = {t:r for t,r in ref['pc32'][str(R)].items() if r['kind']!='function'}
    selected = [f for f in fields if str(f['offset']) in data]
    obs = referents.verify({str(A):data}, im, node, helper_rows={A:dict(code=body.hex(),fields=selected)})
    for t in (939,1009):
        require(data[str(t)]['strings']==KEYS and not rust.refers(im,A,t,('strings',KEYS[::-1])), 'keys')
    require(data['2041']['strings']==[LABEL.hex()] and
            not rust.refers(im,A,2041,('strings',[LABEL.replace(b'3',b'2').hex()])), 'label')
    require(Counter(f['kind'] for f in fields)=={2:40,4:37,9:18},'kinds')
    changed = Counter()
    calls = Counter()
    destinations = {}
    for f, desc in zip(fields,src['refers'],strict=True):
        t,k = f['offset'],f['kind']
        d,low = im.operand(A,t),im.operand(R,t)
        if d!=low:
            changed[k]+=1
        entry = dict(kind=k, high=d, low=low)
        if k==9:
            entry['points_to']=im.pointers[d]
        if k==4:
            calls[d]+=1
        destinations[t]=entry
        print(t,k,hex(d),hex(low),hex(entry.get('points_to',0)),record['symbols'].get(t,desc[1] if desc[0]=='symbol' else desc[0]))
    require(changed=={4:35,2:31} and digest(im.body(A))!=digest(im.body(R)), 'copies')
    print('changed destinations', dict(changed))
    helpers = record['helpers']
    require(len(helpers)==18 and not (set(calls)-set(helpers)-{0x63f0a50}),'coverage')
    for d,r in helpers.items():
        if d==0x4891cf0:
            require((r['size'],r['target_size'])==(220,218),'custom extent')
        else:
            require(r['qualified'],'helper')
        print('helper',hex(d),r['size'],r['target_size'],r.get('fixed'),calls[d])
    require(calls[0x63f0a50]==2 and calls[0x4891cf0]==1,'misses')
    print('34/37 direct sites qualified, two unwind imports, one extent miss')
    raw = im.body(A)
    require(not compare(body, im.body(R), fields)['non_relocation_difference_offsets'], 'low')
    masked = {f['offset']+i for f in fields for i in range(4)}
    require(len(masked)==380 and all(body[i]==0 for i in masked), 'mask')
    def accepts(b):
        return len(b)==len(body) and all(b[i]==(raw[i] if i in masked else body[i]) for i in range(len(b)))
    require(accepts(raw) and not accepts(raw[:-1]) and not accepts(raw+b'\0'), 'extent')
    for i in range(len(raw)):
        bad = bytearray(raw)
        bad[i] ^= 1
        require(not accepts(bad), 'bit')
    print('Rejected extension, truncation and a bit flip per byte')
    record.update(start=A,end=B,target_sha256=SHA,relocations=fields,operands=destinations,data=obs[A])
    proof = HERE/'comparison.json'
    blob = encode(record)
    if args.record:
        proof.write_bytes(blob)
    require(proof.read_bytes()==blob,'record')
    print('comparison.json',digest(blob))
    if args.record:
        return
    path = str(proof.relative_to(Path.cwd()))
    reg = load()
    prior, = [w for w in reg['windows'] if w['start']==R]
    require(prior['source']['path']==str((PRIOR/'bodies.bin').relative_to(Path.cwd())) and
            prior['source']['offset']==4136 and prior['source']['body_sha256']==digest(body),'prior window')
    window = dict(id='node115-aw-order-content-571e250',label='OrderAction MessagePack ContentDeserializer',
                  target='node115',component='action-wire',dependency='vendored-crates',start=A,end=B,
                  source_kind='published-crate rebuild (reused for an additional target copy of the same compiled body)',
                  source=prior['source'],target_body_sha256=digest(raw),evidence=path,
                  boundary_basis='Complete node #115 FDE, matching STT_FUNC, CIE, placed FDE and LSDA',
                  relocations=dict(path=path,pointer=['relocations']))
    hits=[w for w in reg['windows'] if w['target']=='node115' and w['start']<B and w['end']>A]
    require(hits==[window] or (args.register and not hits),'occupied')
    if args.register:
        upsert_windows([window],shard='research/byte-windows/fp-action-wire.json',evidence={path:digest(blob)})
    else:
        require(reg['evidence_sha256'][path]==digest(blob),'pin')


if __name__=='__main__':
    main()
