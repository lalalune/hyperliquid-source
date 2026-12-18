"""RE-005 #3912. Test three SeqAccess calls without assigning a twin by address."""
import argparse
from collections import defaultdict
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent/'RE-005-action-vote-cleanup-18952d0'))
from cleanup import ROWS, compare, digest, encode, frame, link, original, qualify, require, rust, scope, uw

PARENT = 0x180f630
EXPECTED = HERE.parent/'RE-005-action-expected-180f630'
SITES = {PARENT:[749,783,827,871],0x186f980:[813],0x18500a0:[418,478],
         0x18711e0:[253],0x1872160:[253]}


def extract(directory):
    units = int(directory.name)
    paths = sorted((directory/rust.TRIPLE/'release/deps').glob('direct-*.o'))
    functions, shared, index = {}, {}, defaultdict(list)
    for p in paths:
        if p.read_bytes()[:4] == b'\x7fELF':
            functions[p], data = rust.read_object(p)
            shared.update(data)
            for s,b,fields in functions[p]:
                index[s].append((p,b,fields))
    # Match the callers before using their full symbol names. The vote
    # variant callers only have these particular layouts in the 24-unit set.
    results = []
    for readers in ([True,False] if units == 24 else [False]):
        callers = {}
        for a,sites in SITES.items():
            if units == 5 and a in (0x18711e0,0x1872160):
                continue
            row = ROWS[a]
            hits = []
            for name in index:
                if rust.short(name) != row['symbol']:
                    continue
                for path,b,fields in index[name]:
                    if ('.alt_action_readers-' in path.name) != readers or b != original(row):
                        continue
                    refs, names = [], {}
                    for f,(k,v) in fields:
                        if k == 'symbol' and f['kind'] == 2 and v in shared:
                            k,v = shared[v](f['addend'])
                        refs.append([k,rust.short(v) if k=='symbol' else v])
                        if f['offset'] in sites:
                            require(k == 'symbol' and f['kind'] == 4 and scope(path)[v] == {1}, 'scope')
                            names[f['offset']] = v
                    if refs == row['refers'] and [f for f,_ in fields] == row['relocations']:
                        hits.append(dict(name=name,unit=path.name,refs=names))
            callers[a], = hits
        helpers = {}
        for o in (783,827,871):
            name = callers[PARENT]['refs'][o]
            (p,code,fields), = index[name]
            require(scope(p)[name] == {1}, 'helper scope')
            obj = uw.Object(p.read_bytes())
            (i,off,size), = [(i,off,size) for names,i,off,size in obj.functions() if name in names]
            require(obj.body(i,off,size) == (code,tuple((f['offset'],4) for f,_ in fields)), 'fields')
            fr = obj.frame(i,off)
            require(fr['range']==size and fr['lsda'] is None, 'unexpected frame')
            sh,pos,end,(cie,_),back = obj._sites[i,off]
            helpers[o] = dict(symbol=name,unit=p.name,sha256=digest(obj.data),code=code.hex(),
                              fields=[f for f,_ in fields],refs=[ref for _,ref in fields],
                              fde_offset=pos,cie_offset=back,fde=obj.section(sh)[pos:end].hex(),
                              cie=cie.hex(),personality=fr['personality'],lsda=None)
        results.append(dict(units=units,readers=readers,callers=callers,helpers=helpers))
    return results


def run(inputs):
    require(inputs['target_sha256']==rust.SHA, 'digest')
    image = rust.Image(rust.NODE.read_bytes())
    node = uw.Image(image.data,uw.TARGET_NAMES)
    for a in SITES:
        r = ROWS[a]
        require(image.ends[a]==r['end'] and compare(original(r),image.body(a),r['relocations'])
                ['relocation_qualified'] and all(rust.refers(image,a,f['offset'],v) is not False
                for f,v in zip(r['relocations'],r['refers'],strict=True)), 'caller')
    builds = inputs['builds']
    require([(b['units'],b['readers']) for b in builds]==[(24,True),(24,False),(5,False)],'builds')
    # Discover candidates from the fixed code alone. Check two independently
    # compiled paths to the first inner callee and two bool callers.
    inner, = {image.operand(0x18500a0,o) for o in (418,478)}
    boolean, = {image.operand(a,253) for a in (0x18711e0,0x1872160)}
    location, = {image.operand(a,331) for a in (0x18711e0,0x1872160)}
    panic, = {image.operand(a,337) for a in (0x18711e0,0x1872160)}
    chosen = {749:inner,783:image.operand(0x186f980,813)}
    hits, diagnostics, checks = {}, {}, []
    for o in (783,827,871):
        key = str(o)
        row = builds[0]['helpers'][key]
        code = bytes.fromhex(row['code'])
        require(len(code)==143 and [(f['offset'],f['kind'],f['width'],f['addend']) for f in row['fields']]
                == [(69,4,4,-4),(133,2,4,-4),(139,9,4,-4)],'helper shape')
        candidates = [a for a,end in image.ends.items() if 0x1400000<=a<0x2624460 and end-a==len(code)
                      and compare(code,image.body(a),row['fields'])['relocation_qualified']]
        require(len(candidates)==3,'candidate count')
        hits[o] = {a:[image.operand(a,f) for f in (69,133,139)] for a in sorted(candidates)}
        print(o,[(hex(a),hex(v[0])) for a,v in hits[o].items()])
        if o==871:
            require(hits[o]==hits[783],'expected ambiguity')
            continue
        target = inner if o==783 else boolean
        dest, = [a for a,v in hits[o].items() if v[0]==target]
        if o==783:
            require(dest==chosen[o],'outer and inner predictors disagree')
        chosen[o] = dest
        _,rec = link(image,dest,code,row['fields'],{69:target,133:location,139:panic},kinds=(2,4,9))
        require(rec['after']['raw_equal'],'helper')
        diagnostics[o] = rec
    for build in builds:
        callers = {int(a):c['refs'] for a,c in build['callers'].items()}
        h = build['helpers']
        require(callers[PARENT]['783']==callers[0x186f980]['813'] and
                callers[PARENT]['749']==callers[0x18500a0]['418']==callers[0x18500a0]['478']
                ==h['783']['refs'][0][1] != h['871']['refs'][0][1], 'visit edge')
        if build['units']==24:
            require(callers[0x18711e0]['253']==callers[0x1872160]['253']==h['827']['refs'][0][1],
                    'bool edge')
        for o in (783,827,871):
            row = h[str(o)]
            require(callers[PARENT][str(o)]==row['symbol'], 'wrong definition')
            observed = image.operand(PARENT,o)
            rec = qualify(image,row,observed)
            if build['units']==5 and o==827:
                require((rec['source_size'],rec['target_size'])==(237,143),'extent control')
            else:
                require(rec['metrics']['relocation_qualified'] and observed in hits[o], 'helper comparison')
                rec['frame'] = frame(node,row,observed)
            print(build['units'],build['readers'],o,hex(observed),rec['source_size'],rec['target_size'])
            checks.append(rec)
    prior, = [r for r in json.loads((EXPECTED/'comparison.json').read_bytes())['records']
              if r['start']==PARENT]
    start = prior['source_offset']
    body = (EXPECTED/'placed.bin').read_bytes()[start:start+prior['end']-PARENT]
    require(digest(body)==prior['source_body_sha256'],'prior')
    placed,result = link(image,PARENT,body,prior['relocations'],chosen)
    print(rust.SHA,hex(PARENT),result['before']['raw_equal_bytes'],result['after']['raw_equal_bytes'],
          len(body),'residual',[f['offset'] for f in result['relocations']])
    return dict(target_sha256=rust.SHA,hits=hits,checks=checks,diagnostics=diagnostics,
                parent=result,placed_hex=placed.hex())


if __name__=='__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--objects',type=Path,nargs=2)
    parser.add_argument('--write',action='store_true')
    args = parser.parse_args()
    path = HERE/'objects.json'
    if args.objects:
        data = encode(dict(target_sha256=rust.SHA, builds=[b for p in args.objects for b in extract(p)]))
        if args.write:
            path.write_bytes(data)
        require(path.read_bytes()==data,'changed objects')
    print('objects.json',digest(path.read_bytes()))
    data = encode(run(json.loads(path.read_bytes())))
    path = HERE/'comparison.json'
    if args.write:
        path.write_bytes(data)
    require(data==path.read_bytes(),'changed comparison')
    print(path.name,digest(data))
