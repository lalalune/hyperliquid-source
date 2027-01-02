"""Static transfer caller with the separate rational oracle at the settle boundary."""
import hashlib
from pathlib import Path
from collections import Counter
from unittest.mock import patch
import runpy
import tempfile
import subprocess as sp
import vault_move_115 as move

here = Path(__file__).resolve().parent
base = runpy.run_path(str(here.parent/'returning-total/replay.py'))
ref = runpy.run_path(str(here.parents[1]/'RE-001-node115-vault-redistribution/rational-reference.py'))['reference']
rows = base['window'](0x44ae810,0x44af2e1,0x44ae810,0x44af2e1)
if not (rows[0x44aee4c] == ('call','0x44ad9e0')):
    raise AssertionError()
if not (rows[0x44aef96] == ('jb','0x44af19c')):
    raise AssertionError()
if not (rows[0x44aefaa] == ('jo','0x44af1c3')):
    raise AssertionError()
if not (base['rel'][0x64e4ea8][:2] == (8,0x4524e40)):
    raise AssertionError()
print('report',base['rel'][0x64e4ea8])
image = move.Image(base['data'])
lay, machine = move.Layout(image), move.machine(image)
leader,user,vault = (bytes([x])*20 for x in (17,204,170))
mask, hi = 2**64-1, 2**63-1
inputs, expected, counts = [], [], Counter()
for n in range(768):
    kind = ('ring','tree')[n%2]
    occupied = n%6 >= 2
    amount = [0,1,2,999999,10**6+1,2**53+1,hi-1,hi][n//6%8]
    initial = [0,1,10**6,hi][n//48%4]
    u = [0,mask,mask-amount,mask-amount+1 if amount else mask][n//192]
    i = [hi,hi-amount,-hi-1,hi-amount+1 if amount else hi][(n//2+n//48)%4]
    aux = bytes((n+3*j)%256 for j in range(12))
    old = move.record(0.25,101,-999,bytes(range(12)))
    source = move.record(0.75,u,i,b'z'*12) if occupied else bytes(24)+aux*2
    before = {leader:old,user:source}
    # The caller evaluator stubs 0x44ad9e0. Supply its post-snapshot records
    # before the stub, on a path with no earlier map accesses.
    entries = {k:ref(initial,amount,move.u(r,0,8),k==user).to_bytes(8,'little')+r[8:]
               for k,r in before.items()}
    case = move.gen_case(0,lay)
    case.update(mode=2,addr=vault,key=user,leader=leader,pol=1,r9=1,
                amount=amount,avail=amount,bal=0,children=[],set_h=0,set_root0=False,
                set_count=0,entries=entries,kind=kind,map_h=0,ring_cap=5,ring_head=4,aux=aux)
    with patch.object(move,'value_of',lambda case,key: initial):
        got, regions, where = move.run_case(machine,lay,case)
    if not (got['panic'] is None and got['regs_ok']):
        raise AssertionError(got['calls'])
    calls = got['calls']
    settle, = [row for row in calls if row[0]=='settle']
    if not (settle[1:6]==('vault',user,amount,initial,'aux')):
        raise AssertionError()
    events = '-' + ''.join({0x64935b0:'U',0x64935e0:'S'}[r[1]]
                           for r in calls[calls.index(settle)+1:] if r[0]=='ovf')
    name = 'map' if kind=='tree' else 'ring'
    result = str(move.u(got['regions']['out'],8,8))+' '+events
    fields = [initial,amount,int(occupied),*aux]
    for k,r in before.items():
        if k!=user or occupied:
            fields.extend([move.u(r,0,8),*r[8:]])
        at = where[k]-regions[name][0]
        result += ' '+got['regions'][name][at:at+48].hex()
    inputs.append(' '.join(map(str,fields))+'\n')
    expected.append(result)
    group = kind,occupied,events
    if not counts[group]:
        print(n,group,settle,result)
    counts[group] += 1
print(sorted(counts.items()))
if not (len(counts)==10):
    raise AssertionError()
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
for mutation in [('tail[28..40].copy_from_slice(&aux)','tail[16..28].copy_from_slice(&aux)'),
                 ('unsigned.checked_add(amount)','Some(unsigned.wrapping_add(amount))'),
                 ('signed.checked_add(delta)','Some(signed.wrapping_add(delta))'),
                 ('Some(delta as f64 / 1_000_000.0)','Some(delta as f64 / 1_000.0)')]:
    build(here/'probe.rs',inputs,expected,3,mutation)
