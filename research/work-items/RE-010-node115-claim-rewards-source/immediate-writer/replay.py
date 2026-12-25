"""Run from project root. Only independent Rust runs, never the target."""
import hashlib
import itertools
from pathlib import Path
import subprocess
import sys
import tempfile

import capstone

sys.path.insert(0, "tools")
from x86_115 import load_image, SHA256

assert __debug__ and SHA256 == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
image = load_image()
packet = Path(__file__).parent
cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
cs.detail = True


def digest(data):
    return hashlib.sha256(data).hexdigest()


def read(va, length):
    offset = image.offset(va)
    return bytes(image.blob[offset:offset+length])


def body(start, end, ranges):
    assert image.exact_fde(start) == (start, end)
    data = read(start, end-start)
    print(hex(start), hex(end), len(data), digest(data))
    ins = {}
    for i in cs.disasm(data, start):
        ins[i.address] = i
        if any(a <= i.address < b for a, b in ranges):
            print(f"{i.address:#x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())
    assert i.address + i.size == end
    return ins


def rip(i):
    return i.address + i.size + i.disp


def run(*cmd, **kw):
    return subprocess.check_output(cmd, text=True, **kw)


print(SHA256, sys.version.split()[0], capstone.__version__, run("rustc", "-V").strip())

edge = body(0x51ca4e0,0x51ca7c4,[(0x51ca572,0x51ca57d)])
assert edge[0x51ca578].op_str == "0x4e3c5a0"
writer = body(0x4e3c5a0,0x4e3c77d,[(0,2**32)])
line = body(0x50e24f0,0x50e2674,[(0,2**32)])
relative = image.relative()
for pc,dest in [(0x4e3c5e0,0x1546570),(0x4e3c663,0x14c3b30),(0x4e3c700,0x64ffe50)]:
    slot = rip(writer[pc])
    assert relative[slot] == dest
    print(hex(pc),hex(slot),hex(dest))
for pc,target in [(0x4e3c5f1,"0x4e3c617"),(0x4e3c61e,"0x4e3c6bc"),
                  (0x4e3c6dc,"0x50e24f0"),(0x4e3c711,"0x4e3c737"),
                  (0x50e253e,"0x51cb290"),(0x50e2600,"0x14c37f0")]:
    assert (writer | line)[pc].op_str == target


def expected(mask, n, mutation=0):
    trace = 's'
    slot = mask & 1
    if mask & 64:
        slot = 0
    if mask & 2 and (slot or mutation == 1):
        slot = 2
    time = sent = 0
    if slot:
        trace += 'e'
        if not mask & 4:
            trace += 'AB'[slot-1]
            sent = 1
            if mask & 8:
                slot = 0
        if sent or mutation != 2:
            time = 9
            if mask & 16:
                trace += 'g'
                if mask & 32 and slot:
                    trace += 'ab'[slot-1]
    return f'case {mask} {n} {trace} {slot} {time} {sent}'


def compare(model):
    cases = list(itertools.product(range(128),[0,127,128,129,1024]))
    with tempfile.TemporaryDirectory() as d:
        path = Path('src/node115-claim-rewards')
        for flag in ['-Copt-level=0','-O']:
            lib = Path(d)/'libnode115_claim_rewards.rlib'
            exe = Path(d)/'probe'
            opts = ['rustc','--edition=2024','-Coverflow-checks=yes',flag]
            run(*opts,'--crate-type=lib','--crate-name=node115_claim_rewards',path/'lib.rs','-o',lib)
            run(*opts,'--test',path/'tests/writer.rs','--extern',f'node115_claim_rewards={lib}','-o',exe)
            rows = [s for s in run(exe,'--nocapture').splitlines() if s.startswith('case ')]
            assert rows == [model(*x) for x in cases]
            print(flag,len(rows),'matched',digest('\n'.join(rows).encode()))
            for m in [1,2]:
                errors = sum(y != model(*x,m) for x,y in zip(cases,rows))
                assert errors
                print('mutation',m,errors)
compare(expected)
