"""Rebuild the pending partition function and check the linked extraction path."""
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

import capstone

sys.path.insert(0, 'tools')
import action_wire_signing_digest_115 as cpu

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
packet = Path(__file__).parent
source = Path('src/action-dispatch/src/callers/pending/cutoff.rs')
image = cpu.load_image(expected=SHA)
rig = cpu.Rig(image)
m = rig.m
digest = lambda data: hashlib.sha256(data).hexdigest()
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
print(SHA, sys.version.split()[0], capstone.__version__)
start = 0x3d5c5d0
_, end = image.exact_fde(start)
target = m.read_code(start, end-start)
assert rig.rel[0x64e4f00] == 0x3bed8a0
edges = {0x2d23819: 0x231bf90, 0x231c058: 0x27048a0, 0x3bed9f7: start,
         0x3bedea2: 0x3d6c090, 0x3bee036: 0x4553fd0, 0x3bee153: 0x4553fd0}
for addr, dest in edges.items():
    assert m.read_code(addr, 5) == b'\xe8' + struct.pack('<i', dest-addr-5)
ranges = [(0x2d237ad,0x2d2381e), (0x231c009,0x231c07e), (0x3bed8a0,0x3bed8d0),
          (0x3bed93e,0x3beda10), (0x3bedb19,0x3bedb94), (0x3beddc4,0x3bedf4e),
          (0x3bee030,0x3bee0c7), (0x3bee14d,0x3bee18f), (0x3bee2ca,0x3bee2fb),
          (0x3d6c090,0x3d6c101), (start,end)]
for fn in (0x2d23610,0x231bf90,0x3bed8a0,0x3d6c090,start):
    _, stop = image.exact_fde(fn)
    body = m.read_code(fn,stop-fn)
    print(hex(fn),hex(stop),digest(body))
    for i in md.disasm(body,fn):
        if any(a<=i.address<b for a,b in ranges):
            print(hex(i.address),i.bytes.hex(),(i.mnemonic+' '+i.op_str).rstrip())

def command(*args):
    return subprocess.check_output(args,text=True)

print(command("rustc","+1.95.0","-Vv").strip())
for tool in ("nm","objcopy","readelf"):
    print(command(tool,"--version").splitlines()[0])
with tempfile.TemporaryDirectory() as tmp:
    builds = []
    for idx in (1,2):
        obj = Path(tmp)/f"{idx}.o"
        code = obj.with_suffix('.bin')
        command("rustc","+1.95.0","--edition=2021","--crate-type=lib","-O",
                "--emit=obj",packet/"build.rs","-o",obj)
        symbols = command('nm','-S','--defined-only',obj)
        print(symbols.strip())
        offset, size, kind, label = symbols.split()
        assert int(offset,16)==0 and kind=='T' and label=='pending_before'
        rel = command('readelf','-Wr',obj)
        print(rel.strip())
        assert '.rela.text' not in rel
        command('objcopy','-O','binary','--only-section=.text.pending_before',obj,code)
        builds.append(code.read_bytes())
        assert len(builds[-1])==int(size,16)
    built = builds[0]
    assert built == builds[1] == target
    for i in range(len(built)):
        bad = bytearray(built)
        bad[i] ^= 1
        assert bad != target
    assert built[:-1] != target and built+b'\0' != target
    print("changed-byte controls",len(built),"length controls 2")
    (packet/'compiler.hex').write_text(built.hex()+'\n', encoding="utf-8")
    info = dict(target_sha256=SHA, component='action-dispatch',label=label,
                va=hex(start), end=hex(end), file_offset=hex(image.offset(start)),
                size=len(target), target_body_sha256=digest(target),
                source=str(source), source_sha256=digest(source.read_bytes()),
                wrapper_sha256=digest((packet/'build.rs').read_bytes()),
                compiler_sha256=digest(built), compiler_hex='compiler.hex',
                source_offset=0, source_length=len(built), raw_equal=built==target,
                raw_equal_bytes=len(built), masks=[], text_relocations=[],
                dependency='rust-core slice partition_point with action-specific clock key')
    (packet/'comparison.json').write_text(json.dumps(info,indent=2)+'\n', encoding="utf-8")

def partition(keys, cutoff):
    rig.reset()
    m.regs[cpu.RDI] = cpu.ACT
    m.regs[cpu.RSI] = len(keys)
    m.regs[cpu.RDX] = cpu.OUT
    m.regs[cpu.RSP] = cpu.STACK_TOP-0x100
    for i, key in enumerate(keys):
        m.memory.put_bytes(cpu.ACT+40*i, struct.pack('<iII',*key))
    m.memory.put_bytes(cpu.OUT, struct.pack('<iII',*cutoff))
    pc = start
    for _ in range(300):
        assert start<=pc<end
        if m.read_code(pc,1)==b'\xc3':
            return m.regs[0]
        if pc not in m.cache:
            m.cache[pc] = cpu.decode(m.read_code,pc)
        pc = m.step(m.cache[pc])
    raise ValueError('step limit')

keys = [(-1,86399,0),(0,0,0),(0,0,1),(0,1,0),(0,1,1),(0,1,2),(0,2,0),
        (0,2**32-1,0),(1,0,0),(1,0,2**32-1),(1,1,0),(2,0,0)]
lines = []
for count in range(len(keys)+1):
    for key in [(-2,0,0),*keys,(0,1,3),(3,0,0)]:
        cut = partition(keys[:count],key)
        assert cut==sum(v<key for v in keys[:count])
        lines.append(" ".join(map(str,(count,*key,cut))))
print(len(lines),"static cutoff cases")
(packet/'cases.txt').write_text("\n".join(lines)+"\n", encoding="utf-8")

def step_until(pc, stops):
    for _ in range(20):
        if pc in stops:
            return pc
        if pc not in m.cache:
            m.cache[pc] = cpu.decode(m.read_code,pc)
        pc = m.step(m.cache[pc])
    raise ValueError('step limit')

for old in (0,1,2,7,2**64-1):
    rig.reset()
    m.regs[cpu.RBX] = cpu.ACT
    m.memory.write(cpu.ACT,8,old)
    branch = step_until(0x3bee084,{0x3bee0a9,0x3bedf20})
    assert (branch==0x3bee0a9)==(old<2)
    value = m.memory.read(cpu.ACT,8)
    assert value == max(0,old-1)
    print("user",old,value,hex(branch))
    for removed in (0,1,3,8):
        m.regs[cpu.R12] = cpu.ACT
        m.regs[cpu.RSP] = cpu.ACT+256
        m.memory.write(cpu.ACT+96,8,old)
        m.memory.write(cpu.ACT+512,8,removed)
        step_until(0x3bedea7,{0x3bedec2})
        value = m.memory.read(cpu.ACT+96,8)
        assert value==max(0,old-removed)
        print("total",old,removed,value)

# Change unsigned setb to setbe in the final nanos comparison.
assert m.read_code(0x3d5c670,3)==bytes.fromhex("0f92c1")
m.cache.pop(0x3d5c670)
m.patches[0x3d5c671]=0x96
changed = partition(keys[:1],keys[0])
assert changed==1
print("mutated equal-key cutoff",changed)
