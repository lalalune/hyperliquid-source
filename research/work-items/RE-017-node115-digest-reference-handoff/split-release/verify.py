"""Normal-entry release dataflow and cleanup slot binding for the history splits."""
import hashlib
import json
import re
import subprocess
from pathlib import Path

import capstone as cs
from capstone.x86 import X86_OP_REG, X86_OP_IMM, X86_REG_RIP, X86_OP_MEM

here = Path(__file__).parent
target = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
binary = Path('artifacts/node/115/hl-node')
sha = lambda b: hashlib.sha256(b).hexdigest()
elf = binary.read_bytes()
assert __debug__ and sha(elf) == target
read = lambda flag: subprocess.check_output(['readelf', flag, binary], text=True)
section, = [l.split() for l in read('-WS').splitlines() if ' .text ' in l]
base, off, size = [int(x, 16) for x in section[3:6]]
ends = {int(a,16):int(b,16) for a,b in re.findall(r'pc=(\w+)\.\.(\w+)', read('-wf'))}
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
slot, dest = 0x64df4a0, 0x635de30
rel, = [l for l in read('-Wr').splitlines() if l.startswith(f'{slot:016x} ')]
assert rel.split()[1:] == ['0000000000000008','R_X86_64_RELATIVE',f'{dest:x}']


def native(a):
    assert base <= a < ends[a] <= base + size
    return elf[a-base+off:ends[a]-base+off]


def compiler(src):
    at = src['offset']
    raw = Path(src['path']).read_bytes()[at:at+src['length']]
    assert sha(raw) == src['body_sha256']
    return raw


def prove(raw, a, expected_slot):
    rows = list(md.disasm(raw, a))
    assert sum(i.size for i in rows) == len(raw)
    code = {i.address:i for i in rows}
    call, = [i for i in rows if i.mnemonic=='call' and i.operands[0].type==X86_OP_REG]
    reg = call.op_str
    aliases = {'rbp':{'rbp','ebp','bp','bpl'},'r12':{'r12','r12d','r12w','r12b'}}[reg]
    refs = [i for i in rows if any(o.type==X86_OP_MEM and o.mem.base==X86_REG_RIP
                                  and i.address+i.size+o.mem.disp==expected_slot
                                  for o in i.operands)]
    load, cleanup = refs
    assert load.mnemonic=='mov' and load.op_str.startswith(reg+', qword ptr')
    assert cleanup.mnemonic=='call'
    # Enumerate reachable (instruction, loaded) states, including back edges.
    todo, visited = [(a,False)], set()
    while todo:
        pc, live = todo.pop()
        if (pc,live) in visited:
            continue
        visited.add((pc,live))
        i = code[pc]
        if i.address == call.address:
            assert live
        if aliases.intersection(i.reg_name(r) for r in i.regs_access()[1]):
            live = pc == load.address
        if i.group(cs.CS_GRP_JUMP):
            assert i.operands[0].type==X86_OP_IMM
            todo.append((i.operands[0].imm,live))
        if i.mnemonic not in ('ret','jmp'):
            todo.append((pc+i.size,live))
    assert (call.address,True) in visited
    tails = []
    for edge in [call,cleanup]:
        idx = rows.index(edge)
        start = idx - (6 if reg=='r12' else 5)
        tail = rows[start:idx]
        assert tail[0].mnemonic=='je' and tail[1].mnemonic=='mov'
        assert tail[1].op_str.startswith('rdi, qword ptr')
        assert [(i.mnemonic,i.op_str) for i in tail[2:]] == (
            [('shl','r13, 5'),('lea','rsi, [r13*2]'),('add','rsi, r13'),('xor','edx, edx')]
            if reg=='r12' else [('shl','rax, 5'),('lea','rsi, [rax + rax*2]'),('xor','edx, edx')])
        tails.append([hex(i.address)+' '+i.mnemonic+' '+i.op_str for i in rows[start-1:idx+1]])
    return load, call, cleanup, tails, len(visited)


regs = [r for shard in ('dep-native-libraries-02','harness-rematch-05')
        for r in json.loads(Path(f'research/byte-windows/{shard}.json').read_text())['windows']]
records = {int(str(r['start']),0):r for r in regs}
alloc = records[dest]['source']
assert native(dest)==compiler(alloc)
graph = json.loads((here.parent/'split-graph/graph.json').read_text())
assert graph['target']==target
results = []
for pair in graph['bodies']:
    for side in ('left','right'):
        a = int(pair[side],16)
        if not any(x[2]=='register' for x in pair['edges']):
            continue
        raw = native(a)
        assert sha(raw)==pair['hashes'][int(side=='right')]
        load, call, cleanup, tails, states = prove(raw,a,slot)
        src = records[a]['source']
        built = compiler(src)
        assert len(raw)==len(built)
        # Check actual harness bytes for the register call and argument operations.
        for edge,tail in zip([call,cleanup],tails):
            lo = int(tail[0].split()[0],16)-a
            hi = edge.address-a+(edge.size if edge==call else cleanup.disp_offset)
            assert raw[lo:hi]==built[lo:hi]
        rejected = []
        for k in [load.address-a+load.disp_offset,call.address-a+call.size-1,
                  cleanup.address-a+cleanup.disp_offset,call.address-a-1]:
            bad = bytearray(raw)
            bad[k] ^= 1
            try:
                prove(bad,a,slot)
            except (ValueError,KeyError,AssertionError):
                rejected.append(k)
                continue
            raise AssertionError(k)
        results.append(dict(start=hex(a),end=hex(ends[a]),native=raw.hex(),source=src,
            load=[hex(load.address),load.bytes.hex(),load.op_str],states=states,
            tails=tails,rejected=rejected))
assert len(results)==8
print(json.dumps(dict(target=target,capstone=cs.__version__,readelf=read('--version').splitlines()[0],
    relocation=rel,allocator=alloc,allocator_hex=native(dest).hex(),records=results),indent=2))
