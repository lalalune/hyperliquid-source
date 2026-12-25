"""Check the constructor and the caller's commit point against node #115."""
from pathlib import Path
import runpy
import tempfile

here = Path(__file__).parent
a = runpy.run_path(str(here.parent/'immediate-writer/replay.py'))
image, body, read, rip, run, digest = (a[k] for k in
    ('image', 'body', 'read', 'rip', 'run', 'digest'))
rel = image.relative()
ins = a['writer'].copy()
ins.update(body(*image.exact_fde(0x14c3b30), [(0, 2**32)]))
for pc, target in [(0x4e3c663,0x14c3b30),(0x14c3b51,0x15020f0),
                   (0x14c3b6d,0x64efce0),(0x14c3be8,0x1680c30),
                   (0x14c3c1b,0x5c87d50)]:
    slot = rip(ins[pc])
    print(hex(pc),hex(slot),hex(rel[slot]))
    assert rel[slot] == target
assert rel[0x64efce0] == 0x14c4770
assert rel[rip(ins[0x14c3c03])+24] == 0x14c3f80
print('initializer',hex(rel[0x64efce0]),'closure',hex(rel[rip(ins[0x14c3c03])+24]))
assert image.exact_fde(0x15020f0) == (0x15020f0,0x15021c2)
parent = digest(read(0x15020f0,210))
print('parent',parent)
assert parent == 'f9381117b20db7c810572e47e140e5d2002c87ac79d3c8464734356aca020cd1'
msg = read(rip(ins[0x14c3bcb]),ins[0x14c3be3].operands[-1].imm)
print(msg.hex())
assert msg == b'called `Result::unwrap()` on an `Err` value'
assert ins[0x4e3c66c].op_str == '0x4e507b0'
assert ins[0x14c3b5a].op_str == '0x14c3bc7'
assert ins[0x14c3bee].mnemonic == 'ud2'
assert [ins[p].operands[0].mem.disp for p in
        [0x14c3b9d,0x14c3ba0,0x14c3ba4,0x14c3b95,0x14c3ba8,0x14c3bae]] == [0,8,16,24,56,64]
none = ins[0x14c3b5c].operands[-1].imm & ((1<<64)-1)
date = ins[0x14c3bae].operands[-1].imm
assert none == 1<<63 and date == 0
with tempfile.TemporaryDirectory() as tmp:
    lib = Path(tmp)/'libnode115_claim_rewards.rlib'
    exe = Path(tmp)/'probe'
    for opt in ['-Copt-level=0','-O']:
        opts = ['rustc','--edition=2024',opt]
        run(*opts,'--crate-name=node115_claim_rewards','--crate-type=lib',
            'src/node115-claim-rewards/lib.rs','-o',lib)
        run(*opts,here/'probe.rs','--extern',f'node115_claim_rewards={lib}','-o',exe)
        actual = run(exe).splitlines()
        def expected(empty, day, invert):
            return ['prepare' if bool(error) != invert else
                    f'prepare interval {bits} {int(empty == 1<<63)} {int(day == 0)}'
                    for error in (0,1) for bits in range(1024)]
        assert actual == expected(none,date,False)
        print(opt,len(actual),'matched',digest('\n'.join(actual).encode()))
        for bad in [(none^1,date,False),(none,date+1,False),(none,date,True)]:
            n = sum(x!=y for x,y in zip(actual,expected(*bad),strict=True))
            assert n
            print('mutation',bad,n)
