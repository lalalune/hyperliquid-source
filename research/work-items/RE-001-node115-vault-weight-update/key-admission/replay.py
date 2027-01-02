"""Compare to the static #115 instruction evaluator up to the debit boundary."""
import hashlib, random, runpy, tempfile
from collections import Counter
from pathlib import Path
from unittest.mock import patch
import subprocess as sp
import vault_move_115 as m

here = Path(__file__).resolve().parent
base = runpy.run_path(str(here.parent/'returning-total/replay.py'))
rows = base['window'](0x44ae810,0x44af2e1,0x44ae810,0x44af2e1)
for name in ('cond_a','cond_b','ratio'):
    va = m.HELPERS[name]
    end = va+m.HELPER_LEN[name]
    base['window'](va,end,va,end)
image = m.Image(base['data'])
lay, machine = m.Layout(image), m.machine(image)
print(lay.k,lay.ovf)
for slot, role in m.SLOTS.items():
    if role in ('cond_a','cond_b','ratio','avail','debit','ovf'):
        print(role,hex(slot),base['rel'][slot])
rng = random.Random(3925)
hi, mask = 2**63-1,2**64-1
leader, user = bytes([7])*20,bytes([8])*20
inputs,expected,counts = [],[],Counter()
for i in range(3072+16*161):
    mode = rng.choice([1,2,2,2,3,2**32+1,2**32+2])
    policy = rng.choice([0,1,1,255])
    flags = rng.choice([0,0,0,1,256])
    addr = rng.choice([bytes(20)]*5+lay.prot_a+lay.prot_b) if i%3==1 else bytes(20)
    key = leader if i%7==0 else user
    delta = rng.choice([-hi-1,-1,0,1,19,10**6,hi])
    avail = rng.choice([0,hi,mask,delta&mask,(delta-1)&mask])
    bits = m.dbits(rng.choice([0.,-1.,1.,0.05,0.0499999999,0.1,1e300,float('inf'),float('nan')]))
    n = rng.randrange(4)
    values = [rng.choice([-hi-1,-1,0,1,20,10**6,hi]) for _ in range(4)]
    if i<256:
        mode,policy,flags,addr,key,n,values[0]=2,1,0,bytes(20),user,0,10**6
        delta,avail,bits=[0,1,10**6,hi][i%4],mask,m.dbits(0.05)+(i//4%5)-2
    if i>=3072:
        j,bit=divmod(i-3072,161)
        addr=(lay.prot_a+lay.prot_b)[j]
        if bit<160:
            addr=bytes(v^(1<<(bit%8)) if t==bit//8 else v for t,v in enumerate(addr))
        mode,policy,flags,key,n,delta,avail=2,1,0,user,0,1,0
        values[0]=-1 if j<8 else 1
    children = [bytes([j])*20 for j in range(1,n+1)]
    entries = {user:m.record(1.,0,0,bytes(12))}
    present = i<3072 and i%11!=0
    if present:
        entries[leader] = m.record(m.bdouble(bits),0,0,bytes(12))
    if key not in entries:
        key = user
    case = m.gen_case(0,lay)
    case.update(mode=mode,pol=policy,r9=flags,addr=addr,key=key,leader=leader,amount=delta,
                avail=avail,bal=0,children=children,set_h=0,set_count=n,set_root0=False,
                entries=entries,kind=('ring','tree')[i%2],map_h=0,ring_cap=5,ring_head=4)
    keys = [addr]+children
    with patch.object(m,'value_of',lambda c,k: values[keys.index(k)]):
        got,_,_ = m.run_case(machine,lay,case)
    if not (got['regs_ok']):
        raise AssertionError()
    trace = '-'
    output = 'panic' if got['panic'] else 'err'+str(m.u(got['regions']['out'],16,2))
    for call in got['calls']:
        if call[0]=='value':
            trace += str(keys.index(call[1]))
        elif call[0]=='avail':
            if not (call[2]==key):
                raise AssertionError()
            trace += 'A'
        elif call[0]=='ovf':
            trace += {lay.ovf['vault-sum']:'C',lay.ovf['leader-total']:'T'}[call[1]]
        elif call[0]=='log':
            if not (call[1]==0x34):
                raise AssertionError()
            trace += 'L'
        elif call[0]=='debit':
            settle, = [r for r in got['calls'] if r[0]=='settle']
            output = 'ok'+str(m.i64(settle[4]))
            break
        else:
            raise AssertionError(call)
    fields = [mode,policy,flags,int(key==leader),
              delta&mask,avail,int(present),bits,n,*addr,*[v&mask for v in values]]
    inputs.append(' '.join(map(str,fields))+'\n')
    expected.append(output+' '+trace)
    group = ('ok' if output.startswith('ok') else output,'C' in trace,'T' in trace)
    if not counts[group]:
        print(i,fields,expected[-1])
    counts[group]+=1
print(sorted(counts.items()))
def build(source, inputs, expected, level, mutation=None):
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        for name in ("amount.rs", "lib.rs"):
            text = (base["src"].parent/name).read_text()
            if mutation and name == "lib.rs":
                if not (text.count(mutation[0]) == 1):
                    raise AssertionError()
                text = text.replace(*mutation)
            (root/name).write_text(text)
        flags = ["rustc", "--edition=2021", "-C", f"opt-level={level}"]
        sp.run(flags + ["--crate-name=weights", "--crate-type=rlib", "lib.rs"], cwd=root, check=True)
        sp.run(flags + [source, "--extern", "weights=libweights.rlib", "-o", "probe"], cwd=root, check=True)
        out = sp.check_output([root/"probe"], input="".join(inputs), text=True)
        diff = sum(a != b for a, b in zip(out.splitlines(), expected, strict=True))
        print(level, mutation, len(expected), "differences", diff, hashlib.sha256(out.encode()).hexdigest())
        if not (bool(diff) == bool(mutation)):
            raise AssertionError()


for level in (0,3):
    build(here/'probe.rs',inputs,expected,level)
for mutation in [('allows_negative(&self.vault)','allows_negative(&self.source)'),
                 ('reserve_exempt(&self.vault)','reserve_exempt(&self.source)')]:
    build(here/'probe.rs',inputs,expected,3,mutation)
