"""Follow the two Bridge2 fields across the registered L1 and rmp-serde cuts."""
import csv
import json
from pathlib import Path
import sys
import capstone

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent/'RE-001-node115-seven-component-closure'))
from hip3 import base, compare, resolve, sha

ROOT = 0x4c1a1e0
LANES = [
    (3694,0x47aace0,0x48ea680,0x598de10,0x49eca20),
    (5282,0x47b06b0,0x4935830,0x598f6c0,0x4b903c0),
]


def edge(t, funcs, pair, a, off, dest):
    obj, f = pair
    (s,) = [s for x,k,s,d in f[2] if (x,k,d)==(off,4,-4)]
    if not (t.read(a+off-1,1)==f[1][off-1:off]==b'\xe8'):
        raise AssertionError()
    if not (resolve(t,a+off)==dest!=resolve(t,a+off+1)):
        raise AssertionError()
    if not (a+off+4<=t.fde[a] and dest in t.fde and dest+1 not in t.fde):
        raise AssertionError()
    return funcs[s.name], [hex(a+off-1),t.read(a+off-1,5).hex(),hex(dest)]


def inspect(t, label):
    folder = Path('work/bepoch12')/label/'x86_64-unknown-linux-gnu/release/deps'
    funcs = {f[0]:(obj,f) for path in base.objects(folder,'alt_state_decode')
             for obj in [base.Obj(path)] for f in obj.funcs}
    (root,) = [v for name,v in funcs.items() if 'Bridge2' in name and 'any_inner' in name
               and len(v[1][1])==19727]
    comparisons, paths, swaps = {}, [], []
    def record(a, pair):
        r = compare(t,a,pair)
        if not (r['result']=='qualified'):
            raise AssertionError()
        source = pair[1][1]
        changed = bytes([source[0]^1])+source[1:]
        if not (not base.byte_progress.compare(changed,t.read(a,len(source)),base.rows_for(pair[1]))['relocation_qualified']):
            raise AssertionError()
        r['fields'] = base.rows_for(pair[1])
        if not (comparisons.setdefault(hex(a),r)==r):
            raise AssertionError()
    record(ROOT,root)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    for field,tracker,reader,visitor,value in LANES:
        parent, first = edge(t,funcs,root,ROOT,field,tracker)
        record(tracker,parent)
        inner, second = edge(t,funcs,parent,tracker,841,reader)
        other, third = edge(t,funcs,parent,tracker,4814,reader)
        if not (inner==other):
            raise AssertionError()
        record(reader,inner)
        # Two assignments give the same normalized parent and dispatcher.
        # At the enclosing call, swapping the actual target address fails.
        (_, other_tracker, other_reader, _, _), = [b for b in LANES if b[0]!=field]
        if not (resolve(t,ROOT+field)!=other_tracker):
            raise AssertionError()
        for wrong, pair in [(other_tracker,parent),(other_reader,inner)]:
            alt = compare(t,wrong,pair)
            if not (alt['result']=='qualified'):
                raise AssertionError()
            swaps.append(alt)
        rows, fourth = edge(t,funcs,inner,reader,310,visitor)
        obj, f = rows
        r = compare(t,visitor,rows)
        src = f[1]
        dst = t.read(visitor,t.fde[visitor]-visitor)
        if not ((len(src),len(dst))==(826,822) and r['result']=='extent mismatch'):
            raise AssertionError()
        if not ('Rows<alt_state_decode::BridgeEpoch' in r['symbol']):
            raise AssertionError()
        if not (('alt_state_decode::Signature' in r['symbol']) == (field==3694)):
            raise AssertionError()
        calls = [first,second,third,fourth]
        for x,b in [(213,0x47a1da0),(244,value)]:
            pair, site = edge(t,funcs,rows,visitor,x,b)
            record(b,pair)
            calls.append(site)
        names = []
        for x,y,b,name in [(208,208,0x924d16,b'BridgeEpoch'),(698,694,0x9385ec,b'duplicate key')]:
            (s,) = [s for off,k,s,d in f[2] if (off,k,d)==(x,2,-4)]
            if not (obj.bytes(s['st_shndx'])[s['st_value']:][:len(name)]==name):
                raise AssertionError()
            if not (resolve(t,visitor+y)==b and t.read(b,len(name))==name!=t.read(b+1,len(name))):
                raise AssertionError()
            names.append([x,y,hex(b),name.decode()])
        def decode(body):
            code = list(md.disasm(body,0))
            if not (sum(i.size for i in code)==len(body)):
                raise AssertionError()
            return code
        left,right = decode(src),decode(dst)
        if not (len(left)==len(right)):
            raise AssertionError()
        # Diagnostic only. Preserve the unequal lengths and raw encodings.
        def shape(i):
            if i.mnemonic.startswith(('j','call')) or 'rip' in i.op_str:
                return i.mnemonic
            return i.mnemonic+' '+i.op_str
        (diff,) = [(i,j) for i,j in zip(left,right) if shape(i)!=shape(j)]
        i,j = diff
        if not (i.address==j.address==414):
            raise AssertionError()
        if not (dst[17:45].hex()=='8b5e0881fb5555000041bc55550000440f42e385db48897c24600f84'):
            raise AssertionError()
        if not (resolve(t,visitor+45)==visitor+j.address):
            raise AssertionError()
        if not (i.bytes.hex()=='48c744240800000000' and j.bytes.hex()=='4c89642408'):
            raise AssertionError()
        r.update(names=names,calls=calls,source=src.hex(),target=dst.hex(),
                 source_fields=base.rows_for(f),instruction_count=len(left),
                 different=[i.address,shape(i),shape(j)])
        paths.append(r)
    if not (len(comparisons)==8):
        raise AssertionError()
    return dict(target_sha256=base.SHA,matched_context=comparisons,extent_misses=paths,
                layout_controls=swaps)


def main():
    if not __debug__:
        raise RuntimeError('replay requires assertions')
    t = base.Target()
    out = inspect(t,'full')
    if not (out==inspect(t,'fullb')):
        raise AssertionError()
    prior = HERE.parent/'RE-001-node115-evm-broadcaster/inventory.tsv'
    with prior.open() as stream:
        rows = {int(r['start'],16):r for r in csv.DictReader(stream,delimiter='\t')}
    for _,tracker,reader,visitor,_ in LANES:
        r = rows[visitor]
        if not (rows[ROOT]['proposal']=='bridge' and rows[tracker]['proposal']=='l1-shared'):
            raise AssertionError()
        if not (r['near']=='-' and r['extended']=='l1-shared'):
            raise AssertionError()
        if not (r['predecessors']==f'f{tracker:x}>f{reader:x}'):
            raise AssertionError()
    out['inventory_sha256'] = sha(prior.read_bytes())
    foundation = HERE.parent/'RE-001-node115-foundation-owner-evidence/functions.tsv'
    with foundation.open() as stream:
        lookup = {int(r['start_va'],16):r for r in csv.DictReader(stream,delimiter='\t')}
    out['owner_evidence'] = []
    for _,_,_,a,_ in LANES:
        r = lookup[a]
        if not (int(r['end_va'],16)==t.fde[a]):
            raise AssertionError()
        if not ((r['class'],r['owner'],r['evidence'])==('map-reader','foundation','duplicate key')):
            raise AssertionError()
        out['owner_evidence'].append(r)
    raw = json.dumps(out,indent=1,sort_keys=True)+'\n'
    if '--write' in sys.argv:
        (HERE/'records.json').write_text(raw)
    if not (raw==(HERE/'records.json').read_text()):
        raise AssertionError()
    print('Two builds, eight qualifying context FDEs, two 826 vs 822 extent misses')


if __name__=='__main__':
    main()
