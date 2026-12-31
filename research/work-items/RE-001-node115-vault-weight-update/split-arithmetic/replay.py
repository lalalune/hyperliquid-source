"""#115 detached arithmetic and five receipt words. No reference-model calls."""
from collections import Counter
from pathlib import Path
import sys, hashlib, random, struct, subprocess, tempfile
import vault_split_body115 as s

here = Path(__file__).resolve().parent
image = s.F.load_image()
assert image.exact_fde(s.ENTRY) == (s.ENTRY,s.ENTRY_END)
print(s.SHA256, *map(hex,image.exact_fde(s.ENTRY)), flush=True)
baseline = sys.argv[1:] == ['baseline']
h = s.Harness(image)
corrupt = {}
for pc,old,new in [(0x44b01f2,0x81,0x80),(0x44afe06,0x73,0x72)]:
    assert image.blob[image.offset(pc)] == old
    corrupt[pc] = s.Harness(image,{pc:new})
locations = s.locations(image)
assert set(locations)==set(s.EVENT_SITES.values())
sites = dict(zip(s.EVENT_SITES, (
    'ChildSum','Cut','Remainder','BalanceGap','RepeatedGap','AdjustedRemainder',
    'Basis','Debit','Profit','Keep','Leader','Depositor','Net','Limit','ClosingGap'
), strict=True))
lo,hi = s.MIN64,s.MAX64
rng = random.Random(3925)
pick = rng.choice
rows = []
for _ in range(1024):
    rows.append([pick([lo,hi,-8000000,4000000,0]),pick([0,0,hi,lo,1]),
                 s.to_bits(pick([0.25,0.5,0.9,-1.,2.])),s.to_bits(pick([0.,0.1,2.,-2.])),
                 pick([lo,hi,0,1000000,-1]),pick([lo,hi,0,100000000]),pick([lo,hi,0]),
                 pick([0,5000,hi]),pick([lo,hi,4000]),pick([0,2,hi])])
inputs,expected = [],[]
counts = Counter()
changed = Counter()
template = s.named_cases()[0]
for row in rows:
    owner,child,ratio,rate,balance,limit,counter,basis,net,replace = row
    c = template
    c.amounts = {s.KEYS[0]:owner,s.KEYS[1]:child}
    c.ratio,c.rate,c.balances,c.limit,c.counter = ratio,rate,(balance,hi),limit,counter
    c.items = {c.key:(s.to_bits(0.9),basis,net)}
    c.effect,c.rewrite = 'rewrite',(replace,net)
    result,log,(end,((units,slot),)) = h.run(c)
    for pc,mutant in corrupt.items():
        if mutant.run(c)[1] != log:
            changed[hex(pc)] += 1
    events = []
    for kind,*args in log:
        if kind=='event':
            va,location = args
            name = s.SITE_NAME[va]
            assert location==locations[va]
            events.append(sites[name])
    status = result[0]
    if status=='ok':
        data = dict(result[1])
        status += ' '+' '.join(map(str,struct.unpack('<5Q',data[8]+data[24]+data[40])))
    else:
        assert status=='none'
    inputs.append(' '.join(map(str,row))+'\n')
    expected.append(f"{status} {end} {units} {slot} [{','.join(events)}]")
    if set(events)-counts.keys():
        print(row,expected[-1], flush=True)
    counts.update(events)
print(counts, Counter(x.split()[0] for x in expected), flush=True)
for profile in ('debug','release'):
    lib = Path('work/vault')/profile
    with tempfile.TemporaryDirectory() as tmp:
        exe = Path(tmp)/'probe'
        flags = ['--cfg','baseline','-Aunused_mut'] if baseline else []
        subprocess.run(['rustc',*flags,'--edition=2021',here/'probe.rs','-L',f'dependency={lib}/deps',
                        '--extern',f'vaults={lib}/libvaults.rlib','-o',exe],check=True)
        out = subprocess.check_output([exe],input=''.join(inputs),text=True)
        differences = [i for i,(x,y) in enumerate(zip(out.splitlines(),expected,strict=True)) if x!=y]
        print(profile,len(rows),len(differences),'differences',hashlib.sha256(out.encode()).hexdigest(), flush=True)
        if differences:
            i = differences[0]
            print(rows[i],expected[i],out.splitlines()[i], flush=True)

        assert len(differences)==(699 if baseline else 0)
if not baseline:
    for name,va in sorted(s.EVENT_SITES.items(),key=lambda x:x[1]):
        print(hex(va),hex(locations[va]),sites[name],counts[sites[name]], flush=True)
    assert len(changed)==len(corrupt)
    print('mutated call traces',changed, flush=True)
