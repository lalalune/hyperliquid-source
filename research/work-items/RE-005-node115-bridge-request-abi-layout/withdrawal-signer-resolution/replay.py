"""Compare two Rust builds with interpreted #115 stores and caller routing."""
import collections
import hashlib
from pathlib import Path
import subprocess
import sys
import capstone

sys.path.insert(0, "tools")
import staking_snapshot_members115 as m

sha = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
image = m.load_image(expected=sha)
print("Linux x86-64 #115", sha)
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True
ops = {}
for start in (0x44d7210, m.BY_ADDRESS, 0x4551810, 0x37c5530):
    _, end = image.exact_fde(start)
    pos = image.offset(start)
    body = image.blob[pos:pos+end-start]
    print("FDE", hex(start), hex(end), hex(pos), hashlib.sha256(body).hexdigest())
    for i in md.disasm(body, start):
        ops[i.address] = i
        if start == m.BY_ADDRESS or 0x44d748c <= i.address <= 0x44d74c3 or 0x44d75d9 <= i.address <= 0x44d7627:
            print(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str)
    assert i.address+i.size == end
call = ops[0x44d749a]
slot = call.address + call.size + call.operands[0].mem.disp
assert call.mnemonic == 'call' and image.relative()[slot] == m.BY_ADDRESS
print("relative", hex(slot), hex(m.BY_ADDRESS))
assert ops[0x44d748f].op_str == 'rcx, qword ptr [r12 + 0x58]'
assert ops[0x44d74c3].operands[0].imm == 0x44d75d9
success = ops[0x44d74be].operands[1].imm
oracle = m.Members(image)
def word(n):
    return n.to_bytes(8, 'little')

def worlds():
    for label, entry, w in m.all_cases():
        if entry != m.BY_ADDRESS:
            break
        yield w
    for outer in ('ring', 'tree'):
        for kind in ('vec', 'tree'):
            w = m.member_world(487, outer, 1, (kind,), (9,), 'first', 'first')
            for bit in range(160):
                a = bytearray(w['signer'])
                a[bit//8] ^= 1 << (bit%8)
                yield dict(w, signer=bytes(a))

inputs, expected = bytearray(), bytearray()
counts = collections.Counter()
duplicates = 0
for n, w in enumerate(worlds()):
    scratch = bytes((n+j*17)%256 for j in range(112))
    inputs.extend(word(w['epoch']) + w['signer'] + scratch + word(len(w['snaps'])))
    for snap in w['snaps']:
        inputs.extend(word(snap['epoch']) + word(len(snap['entries'])))
        for key, address in reversed(snap['entries']):
            inputs.extend(key+address)
    before = oracle.start(w)
    oracle.put(m.OUT_AT, scratch)
    oracle.machine.run(m.BY_ADDRESS, {m.RDI:m.OUT_AT, m.RSI:m.S_AT, m.RDX:m.SIGNER_AT, m.RCX:w['epoch']})
    result = oracle.finish(before, oracle.data(m.OUT_AT, 112), None)
    tag = int.from_bytes(result[:2], 'little')
    counts[hex(tag)] += 1
    if tag == success:
        keys = [k for s in w['snaps'] if s['epoch']==w['epoch'] for k,a in s['entries'] if a==w['signer']]
        if len(keys)>1:
            assert result[2:34] != keys[0]
            duplicates += 1
        expected.extend(result + bytes([0xd6])*112 + result[2:34])
    else:
        expected.extend(result + result + bytes(32))
assert duplicates and len(counts)==3
print("statuses", counts, "first-match rejected", duplicates, "input", hashlib.sha256(inputs).hexdigest())
for level in (0, 3):
    got = subprocess.check_output([Path(sys.argv[1])/f'probe{level}'], input=inputs)
    assert got == expected
    print("opt", level, "cases", len(got)//256, "bytes", len(got), hashlib.sha256(got).hexdigest())
