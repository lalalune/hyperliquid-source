#!/usr/bin/env python3
"""MIT; offline #115 residual census. Default verifies, --write regenerates."""
import bisect, collections, csv, gzip, hashlib, importlib.util, io, json, platform, re, struct, subprocess, sys
from pathlib import Path
import capstone
P = Path(__file__).resolve().parent
ROOT = P.parents[2]
REV = 'ec7f56d498476404f0b9aaa17cfe6daf04a1677d'  # fetched origin/main, fixed snapshot; expanded in measurements
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
sys.path.insert(0, str(ROOT / 'tools'))
from fde_extents import fde_extents
OP = ROOT / 'research/work-items/RE-001-node115-fde-component-ownership/ownership.py'
spec = importlib.util.spec_from_file_location('ownership', OP)
ow = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ow)

def git(*args):
    return subprocess.check_output(['git', *args], cwd=ROOT)

def digest(b):
    return hashlib.sha256(b).hexdigest()

def run():
    revision = git('rev-parse', REV).decode().strip()
    inputs = {}
    def read(path):
        b = git('show', revision + ':' + path)
        inputs[path] = digest(b)
        return b
    paths = git('ls-tree', '-r', '--name-only', revision, 'research/work-items').decode().splitlines()
    inventories = sorted(p for p in paths if p.endswith('-mapped-inventory/inventory.tsv'))
    claims = collections.defaultdict(set)
    for p in inventories:
        for r in csv.DictReader(io.StringIO(read(p).decode()), delimiter='\t'):
            claims[int(r.get('start_va', r.get('start')), 16)].add(p.split('/')[-2])
    coverage = json.loads(read('research/catalogue/byte-coverage.json'))
    windows = [r for r in coverage['windows'] + coverage.get('extent_mismatches', []) if r['target'] == 'node115']
    # Any compared interval overlap removes a record from the no-compared-window list.
    merged = []
    for a,b in sorted((r['start'], r['end']) for r in windows):
        if merged and a <= merged[-1][1]: merged[-1][1] = max(merged[-1][1], b)
        else: merged.append([a,b])
    ends = [b for a,b in merged]
    def compared(a,b):
        i = bisect.bisect_right(ends, a)
        return i < len(merged) and merged[i][0] < b
    data = (ROOT/'artifacts/node/115/hl-node').read_bytes()
    assert digest(data) == SHA, 'wrong artifact'
    image = ow.Image(data)
    fde_summary, fdes, gaps = fde_extents(data)
    fdes.sort(key=lambda r:r['start'])
    starts = [r['start'] for r in fdes]
    assert len(starts) == len(set(starts)) == 135313
    def container(va):
        i = bisect.bisect_right(starts, va)-1
        return starts[i] if i >= 0 and va < fdes[i]['end'] else None
    residual = [r for r in fdes if not compared(r['start'],r['end'])]
    selected = [r for r in residual if r['start'] not in claims]
    chosen = {r['start'] for r in selected}
    # Demonstrate interval controls, including exact exclusive-end adjacency.
    for a,b in merged[:20]:
        assert compared(a,b) and compared(a,a+1) and compared(b-1,b)
    assert not compared(0,1)
    locs = image.locations()
    rows = {}
    for r in selected:
        a,b = r['start'],r['end']; off=image.offset(a)
        rows[a]={'start':hex(a),'end':hex(b),'size':b-a,'fde':hex(r['fde']),
                 'body_sha256':digest(data[off:off+b-a]),'calls':[], 'callers':[],
                 'panic_location_refs':[], 'indirect_calls_unresolved':[], 'undecoded_suffix_bytes':0}
    engine=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    rip=re.compile(r'\[rip ([+-]) (0x[0-9a-f]+|\d+)\]')
    undecoded=[]; call_count=0
    for r in fdes:
        a,b=r['start'],r['end']; off=image.offset(a); reached=a; row=rows.get(a)
        for pc,n,op,args in engine.disasm_lite(data[off:off+b-a],a):
            reached=pc+n
            match=rip.search(args) if op=='call' or row is not None else None
            ref=None
            if match:
                delta=int(match[2],0)*(1 if match[1]=='+' else -1)
                ref=pc+n+delta
            if row is not None and ref is not None:
                loc=ref if ref in locs else image.relative.get(ref)
                if loc in locs:
                    at=image.offset(loc)
                    length,line,column=struct.unpack_from('<QII',data,at+8)
                    row['panic_location_refs'].append({'site':hex(pc),'location':hex(loc),'path':locs[loc],
                        'line':line,'column':column,'instruction':op+' '+args,
                        'instruction_bytes':data[image.offset(pc):image.offset(pc)+n].hex(),
                        'location_bytes':data[at:at+24].hex()})
            if op!='call': continue
            call_count+=1
            target=int(args,16) if args.startswith('0x') else image.relative.get(ref)
            kind='direct' if args.startswith('0x') else 'relocated-rip-slot'
            if target is None:
                if row is not None: row['indirect_calls_unresolved'].append(hex(pc))
                continue
            if row is not None:
                row['calls'].append({'site':hex(pc),'target':hex(target),'kind':kind})
            dest=container(target)
            if dest in chosen:
                rows[dest]['callers'].append({'fde':hex(a),'site':hex(pc),'target':hex(target),'kind':kind})
        if reached!=b: undecoded.append([hex(a),b-reached])
        if row is not None: row['undecoded_suffix_bytes']=b-reached
    ordered=sorted(rows.values(),key=lambda r:(-r['size'],int(r['start'],16)))
    content=''.join(json.dumps(r,separators=(',',':'), sort_keys=True)+'\n' for r in ordered).encode()
    doubles=[{'start':hex(r['start']),'size':r['end']-r['start'],'claims':sorted(claims[r['start']])}
             for r in fdes if len(claims[r['start']])>1]
    doubles.sort(key=lambda r:(-r['size'],r['start']))
    for path in [OP,ROOT/'tools/fde_extents.py',ROOT/'tools/elf_index.py']:
        inputs[str(path.relative_to(ROOT))]=digest(path.read_bytes())
    summary={'target_sha256':SHA,'reference_commit':revision,'checkout_commit_at_authoring':'18a3ec4d491f10a00d32f7a97aa2cdc7d685ab4e',
       'inventory_count':len(inventories),'fde_count':len(fdes),'no_compared_window_count':len(residual),
       'no_compared_window_bytes':sum(r['end']-r['start'] for r in residual),
       'unclaimed_count':len(rows),'unclaimed_bytes':sum(r['size'] for r in ordered),
       'unclaimed_at_least_4096_count':sum(r['size']>=4096 for r in ordered),
       'unclaimed_at_least_4096_bytes':sum(r['size'] for r in ordered if r['size']>=4096),
       'double_claim_count':len(doubles),'decoded_calls_all_fdes':call_count,
       'unclaimed_call_sites':sum(len(r['calls']) for r in ordered),
       'unclaimed_incoming_sites':sum(len(r['callers']) for r in ordered),
       'unclaimed_with_location_refs':sum(bool(r['panic_location_refs']) for r in ordered),
       'unclaimed_unresolved_indirect_calls':sum(len(r['indirect_calls_unresolved']) for r in ordered),
       'decode_incomplete_fdes':undecoded,'inputs_sha256':dict(sorted(inputs.items())),
       'tools':{'python':platform.python_version(),'capstone':capstone.__version__},
       'options':{'capstone':'x86-64 disasm_lite; skipdata disabled; linear decode each FDE; no target execution',
       'selection':'no overlap with any node115 catalogue window (including extent mismatches), no exact-start mapped-inventory claim',
       'callers':'decoded call instructions from all FDEs; direct immediates and RIP slots with R_X86_64_RELATIVE only; no jumps or address-taken refs',
       'paths':'RIP references to candidate 24-byte Location structs selected by ownership.Image.locations; references are not proven panic call arguments'},
       'controls':['target digest asserted','unique FDE count asserted','compared interval hit and disjoint controls']}
    outputs={'unclaimed.jsonl.gz':gzip.compress(content,mtime=0),
             'double-claims.json':(json.dumps(doubles,indent=2, sort_keys=True)+'\n').encode(),
             'measurements.json':(json.dumps(summary,indent=2, sort_keys=True)+'\n').encode()}
    for name,b in outputs.items():
        if '--write' in sys.argv: (P/name).write_bytes(b)
        else: assert (P/name).read_bytes()==b, 'replay mismatch: '+name
    print(json.dumps({k:v for k,v in summary.items() if k not in ('inputs_sha256','decode_incomplete_fdes','options')},indent=2, sort_keys=True))
    print('PASS: generated' if '--write' in sys.argv else 'PASS: exact replay')
if __name__=='__main__': run()
