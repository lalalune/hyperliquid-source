"""Static rotation call chain and independent Rust retirement traces."""
import json
from pathlib import Path
import runpy
import tempfile

here = Path(__file__).parent
a = runpy.run_path(str(here.parent / 'post-flush/replay.py'))
body, run, read, rip, digest = (a[k] for k in ('body','run','read','rip','digest'))
base = 0x4e507b0
ins = a['writer'] | body(base, 0x4e50885, [(0,2**32)])
ins.update(body(0x582c410, 0x582c5ca, [(0,2**32)]))
for pc, target in [(0x4e3c66c,base),(0x4e507bc,0x14c3950),(0x4e507c4,0x1533e80),
                   (0x4e507d8,0x14c4d00),(0x4e507ec,0x582c410)]:
    assert ins[pc].mnemonic == 'call' and ins[pc].op_str == hex(target)
for pc, name in [(0x4e50808,'close'),(0x582c43c,'write'),
                 (0x582c443,'__errno_location'),(0x582c53d,'memmove')]:
    slot = rip(ins[pc])
    row, = [r for r in a['relocs'] if r.startswith(f'{slot:016x} ')]
    assert name+'@' in row
    print(row)
for pc, op in [(0x582c41f,'jne 0x582c4e4'),(0x582c434,'je 0x582c4e4'),
               (0x582c458,'je 0x582c4f0'),(0x582c45e,'add rbx, rax'),
               (0x582c489,'call r15'),(0x582c492,'call r12'),
               (0x582c4a9,'jne 0x582c511'),(0x582c4b0,'jmp 0x582c461')]:
    assert f'{ins[pc].mnemonic} {ins[pc].op_str}' == op
retry = ins[0x582c4a6].operands[1].imm
assert retry == a['retry'] == 4

# Verify the one remaining PC32 field of the registered caller against the
# observed destination, without modifying the registered comparison.
old = here.parents[1] / 'RE-001-node115-alt-line-writer-placements'
r = json.loads((old/'records.json').read_text(encoding="utf-8"))['records'][44]
field, = r['relocations']
assert field['offset'] == 61 and field['kind'] == 4 and field['addend'] == -4
assert 'BufWriter' in field['symbol'] and 'Drop' in field['symbol']
off = r['source_offset']
src = (old/'linked-code.bin').read_bytes()[off:off+213]
dst = read(base,213)
assert digest(src) == r['source_body_sha256'] and digest(dst) == r['target_body_sha256']
delta = [i for i in range(213) if src[i] != dst[i]]
print('registered caller', digest(src), 'raw differing offsets', delta, field)
assert set(delta) <= set(range(61,65))
assert int.from_bytes(dst[61:65],'little',signed=True) == 0x582c410 - 4 - (base+61)

def oracle(size, script, mutation=0):
    trace = 'o' if size < 0 and mutation != 3 else ''
    sent = 0
    for attempt in range(1 if mutation == 1 else 2):
        if attempt and mutation == 2 and sent < size:
            sent = 0
        while sent < size:
            trace += str(sent)
            script, op = divmod(script,5)
            if op == 0:
                sent = size
            elif op == 1:
                sent += 1
            elif op != 3 or (attempt and mutation == 4):
                break
    return trace + 'c7'

def traces(m=0):
    return [oracle(n,s,m) for n in range(-1,6) for s in range(625)]

expected = traces()
for m in range(1,5):
    count = sum(x != y for x,y in zip(expected,traces(m),strict=True))
    assert count
    print('mutation',m,count)
with tempfile.TemporaryDirectory() as tmp:
    lib = Path(tmp)/'libnode115_claim_rewards.rlib'
    exe = Path(tmp)/'probe'
    for opt in ['-Copt-level=0','-O']:
        args = ['rustc','--edition=2024',opt]
        run(*args,'--crate-name=node115_claim_rewards','--crate-type=lib',
            'src/node115-claim-rewards/lib.rs','-o',lib)
        run(*args,here/'probe.rs','--extern',f'node115_claim_rewards={lib}','-o',exe)
        actual = run(exe)
        assert actual.splitlines() == expected
        print(opt,len(expected),'matched',digest(actual.encode()))
