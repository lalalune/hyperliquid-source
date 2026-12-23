"""Compare the grouped recorder with the #115 tables, without running the node."""
from pathlib import Path
import runpy
import struct
import subprocess
import tempfile

packet = Path(__file__).parent
api = runpy.run_path(str(packet.parent/'ledger-time/replay.py'))
trace, ins, rel, rip, read, run, digest = (api[k] for k in
    ('trace','ins','rel','rip','read','run','digest'))
trace(0x51ca4e0, (0x51ca582,0x51ca75a))
for site, dest in [(0x51ca59d,0x1629690),(0x51ca5c6,0x15ed960),
                   (0x51ca623,0x162a9a0),(0x51ca693,0x16290d0)]:
    slot = rip(ins[site])
    assert rel[slot]==dest
    print(hex(site),hex(slot),hex(dest))
trace(0x15ed960,(0x15ed960,0x15ed96e),(0x15eda39,0x15edae7))
trace(0x16290d0)
assert ins[0x51ca755].operands[0].imm==0x4e3be20
constant = read(rip(ins[0x51ca5be]),8)
bits = int.from_bytes(constant,'little')
exp = bits >> 52
assert 0x3e0 <= exp < 0x3ff
mantissa = (bits & ((1<<52)-1)) | (1<<52)
product = (mantissa << ((exp+0x2d)&127)) * ins[0x15eda92].operands[1].imm
delay, rem = divmod(product,1<<96)
assert rem < 1<<95 and delay==100_000_000
assert delay * ins[0x51ca5fa].operands[1].imm >> 90 == 0
print('delay',constant.hex(),hex(product),delay)
fallback = read(rip(ins[0x51ca6e2]),12)
print('fallback',fallback.hex())
assert fallback==struct.pack('<iII',0x7fffd6de,86399,999999999)
offsets = read(rip(ins[0x1629143]),401)
flags = read(rip(ins[0x1629269]),400)
print('prior leaps',offsets.hex())
print('flags',flags.hex())
assert offsets[0]==0 and offsets[400]==97
assert all(offsets[k+1]-offsets[k]==1-(flags[k]>>3) for k in range(400))
data, expected = bytearray(),bytearray()
pack = struct.Struct('<iII').pack
for year in range(-262143,262143):
    k = year%400
    ordinal = 365 + offsets[k+1]-offsets[k]
    date = year<<13 | ordinal<<4 | flags[k]
    data.extend(pack(date,86399,900_000_000))
    # The final day + 1 is precisely the next year start in the cycle.
    assert 365*k+offsets[k]+ordinal == 365*(k+1)+offsets[k+1]
    new = year+1
    rejected = ((new+0xfffc0001)&0xffffffff) < 0xfff80002
    assert rejected == (new==262143)
    expected.extend(fallback if rejected else pack(new<<13|16|flags[new%400],0,0))
ends = len(data)//12
for ordinal in range(1,366):
    date = ordinal<<4 | flags[0]
    for n in [0,899999999,900000000,999999999,1000000000,1899999999,1900000000,1999999999]:
        data.extend(pack(date,86399,n))
        boundary = (1+(n>=10**9))*10**9
        if n+delay>=boundary:
            expected.extend(pack(date+16,0,n+delay-boundary))
        else:
            expected.extend(pack(date,86399,n+delay))
print('year ends',ends,'other probes',len(data)//12-ends,digest(data))
with tempfile.TemporaryDirectory() as tmp:
    w = Path(tmp)
    (w/'sink.rs').write_bytes((api['source']/'tests/sink.rs').read_bytes())
    (w/'probe.rs').write_bytes((packet/'probe.rs').read_bytes())
    for build in range(2):
        flags_rust = ['rustc','--edition=2024','-O','-C','overflow-checks=yes']
        run(*flags_rust,'--crate-name=node115_claim_rewards','--crate-type=rlib',
            (api['source']/'lib.rs').resolve(),cwd=w)
        run(*flags_rust,'--extern','node115_claim_rewards=libnode115_claim_rewards.rlib',
            'probe.rs',cwd=w)
        out = subprocess.check_output([w/'probe'],input=data)
        assert out==expected
        assert out!=data and out[12*(ends-1):12*ends]==fallback
        mutant = bytearray(expected)
        mutant[0]^=1
        assert out!=mutant
        print(build,len(out)//12,digest(out),'no delay and changed flag rejected')
