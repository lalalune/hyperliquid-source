"""RE-015 i3909. Static comparison of three linked serializer families."""
from hashlib import sha256
import platform
import sys
import capstone

sys.path.insert(0, 'tools')
from re015_spot_mark_callers_115 import TARGET, TARGET_SHA256, sections, eh_frame_records

families = [
    (0x25d67b0, 0x25e9f10, 0x22e3810, 0x2751d30, 0x231e050),
    (0x3671210, 0x3d51450, 0x3d4d420, 0x4207a30, 0x43bd910),
    (0x50bc2b0, 0x57cfd20, 0x5361090, 0x4d72c90, 0x5963a10),
]
data = TARGET.read_bytes()
assert sha256(data).hexdigest() == TARGET_SHA256
print('RE-015 #115', TARGET_SHA256, platform.machine(), platform.python_version(), capstone.__version__)
secs = sections(data)
text, = [s for s in secs if s['name'] == '.text']
_, fdes = eh_frame_records(data, secs)
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True


def compare(va, raw, expected_calls, reference=None, show=True):
    aligned = bytearray(raw)
    calls = []
    ins = list(md.disasm(raw, va))
    assert sum(i.size for i in ins) == len(raw)
    starts = {i.address for i in ins}
    for i in ins:
        if i.mnemonic.startswith('j'):
            assert i.operands[0].imm in starts
        if i.mnemonic == 'call':
            assert i.bytes[0] == 0xe8 and i.size == 5
            calls.append(i.operands[0].imm)
            at = i.address - va
            aligned[at+1:at+5] = bytes(4)
        if show and (reference is None or i.mnemonic == 'call'):
            print(hex(i.address), i.bytes.hex(), (i.mnemonic + " " + i.op_str).rstrip())
    assert calls == expected_calls, [hex(x) for x in calls]
    assert reference is None or aligned == reference
    return aligned


refs = {}
for parent, uint, name, scalar, growth in families:
    for role, va, size, edges in [
        ('parent', parent, 659, [uint, name, scalar] + [growth]*7),
        ('uint', uint, 901, [growth]*9),
        ('kind', name, 519, [growth]*6),
        ('scalar', scalar, 364, [growth]*4),
    ]:
        f, = [f for f in fdes if f['start'] <= va < f['end']]
        assert (f['start'], f['end']) == (va, va+size)
        off = text['offset'] + va - text['address']
        raw = data[off:off+size]
        print(role, hex(va), hex(va+size), hex(off), sha256(raw).hexdigest())
        aligned = compare(va, raw, edges, refs.get(role))
        refs.setdefault(role, aligned)
        print('linked copies agree outside checked rel32', sha256(aligned).hexdigest())
        if role == 'parent':
            for pos in (0x88+3, 0x98+1, 0xb0+1, 0x103):
                bad = bytearray(raw)
                bad[pos] ^= 1
                try:
                    compare(va, bad, edges, aligned, False)
                except AssertionError:
                    print('rejected xor 1 at', hex(va+pos))
                else:
                    raise ValueError('mutation accepted')
print("PASS RE-015 #115 12 complete FDE decodes, 87 direct calls, 12 rejected mutations")
