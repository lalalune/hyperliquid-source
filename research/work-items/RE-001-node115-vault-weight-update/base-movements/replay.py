"""Detached instruction evaluation. No target execution."""
from pathlib import Path
import runpy, itertools, struct, subprocess as sp, tempfile, hashlib
import risk_position_update115 as cpu
from risk_position_update115 import RDI, RSI, RDX, RAX

here = Path(__file__).resolve().parent
base = runpy.run_path(str(here.parent/'returning-total/replay.py'))
image = cpu.load_image(expected=base['digest'])
debit, credit, entry = 0x447db40, 0x4472ea0, 0x4717ed0
vm = cpu.Machine(image)
vm.real = {entry}
mem = vm.memory
slot = 0x64e4ea8
if not (image.relative()[slot] == 0x4524e40):
    raise AssertionError()
mem.statics[slot] = 0x4524e40
ctx, user, row, bucket = [cpu.HEAP_BASE+i*4096 for i in range(4)]
key = bytes([3])*20

def evaluate(is_credit, start, delta, present=True, count=0):
    mem.reset(0x10000)
    mem.put_bytes(ctx, bytes(4096))
    mem.put_bytes(user, key)
    mem.put_bytes(ctx+0x68, struct.pack('<QQ',row-152,2))
    mem.put_bytes(bucket-8, struct.pack('<Q',1))
    mem.put_bytes(row, bytes(152))
    mem.put_bytes(row+0x20, struct.pack('<Q', count))
    mem.put_bytes(row+0x48, struct.pack('<q',start))
    events = []
    def probe(m):
        if not (m.regs[RDI]==ctx+0x78):
            raise AssertionError()
        m.regs[RAX] = bucket if present else 0
    def insert(m):
        p = m.regs[RSI]
        if not (mem.read(p,8)==ctx+0x128 and mem.bytes_at(p+32,20)==key):
            raise AssertionError()
        events.append('member')
    def vacant(m):
        if not (not present and not start and not count):
            raise AssertionError()
        if not (m.regs[RSI]==ctx+0x78 and m.regs[RDX]==ctx+0x60 and mem.bytes_at(m.regs[cpu.R8],20)==key):
            raise AssertionError()
        if not (mem.read(m.regs[cpu.R9]+0x48,8)==0):
            raise AssertionError()
        mem.put_bytes(row,mem.bytes_at(m.regs[cpu.R9],120))
        mem.put_bytes(m.regs[RDI],struct.pack('<QQ',ctx+0x60,bucket))
    def overflow(m):
        if not (events==['member'] and mem.read(row+72,8)==start%(1<<64)):
            raise AssertionError()
        events.append('overflow')
    vm.calls = {0x4717440:lambda m:m.regs.__setitem__(RAX,0),0x3ee6740:probe,
                0x3708fc0:insert,0x3ec8320:vacant}
    vm.slots = {0x4524e40:overflow}
    vm.run(credit if is_credit else debit,{RDI:ctx,RSI:user,RDX:delta})
    if not (mem.read(row+32,8)==count and mem.read(ctx+0x4a8,8)==0):
        raise AssertionError()
    return struct.unpack('<q',mem.bytes_at(row+72,8))[0], events.count('overflow'), events.count('member')

if __name__ == '__main__':
    for fn in (debit,credit,entry):
        bounds = image.exact_fde(fn)
        base['window'](*bounds,*bounds)
    hi = (1<<63)-1
    inputs, expected = [], []
    for c,x,n in itertools.product(range(2),[-hi-1,-hi,-1,0,1,hi-1,hi],[0,1,2,hi-1,hi]):
        for present in ([0,1] if x==0 else [1]):
            out = evaluate(c,x,n,present)
            if present:
                if not (evaluate(c,x,n,True,3)==out):
                    raise AssertionError()
            inputs.append(f'{c} {present} {x} {n}\n')
            expected.append(' '.join(map(str,out)))
            print(inputs[-1].strip(),'=>',*out)
    print(vm.steps, 'steps')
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

if __name__ == '__main__':
    for level in (0,3):
        build(here/'probe.rs',inputs,expected,level)
    for mutation in [('row.start.saturating_add(change)','row.start.wrapping_add(change)'),
                     ('Movement::Debit(..) => -units','Movement::Debit(..) => units'),
                     ('self.members.insert(key);','if units != 0 { self.members.insert(key); }')]:
        build(here/'probe.rs',inputs,expected,3,mutation)
