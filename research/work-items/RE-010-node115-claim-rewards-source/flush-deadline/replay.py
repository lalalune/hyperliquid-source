"""Static timer and target calendar tables versus independent Rust."""
import bisect
from fractions import Fraction
from pathlib import Path
import runpy
import struct
import subprocess
import tempfile

here = Path(__file__).parent
a = runpy.run_path(str(here.parent / 'immediate-writer/replay.py'))
body, run, read, rip, digest = (a[k] for k in ('body', 'run', 'read', 'rip', 'digest'))
timer = body(0x154ce40, 0x154cfe0, [(0, 2**32)])
submit = body(0x14c37f0, 0x14c389b, [(0x14c3838, 0x14c3859)])
for pc, dest in [(0x14c383f, 0x154ce40), (0x154ce88, 0x15ed960),
                 (0x154cee3, 0x162a9a0), (0x154cf4f, 0x16290d0)]:
    slot = rip((timer | submit)[pc])
    print(hex(pc), hex(slot), hex(a['relative'][slot]))
    assert a['relative'][slot] == dest
date = body(0x16290d0, 0x16292fc, [(0, 2**32)])
body(0x15ed960, 0x15edb81, [(0, 2**32)])
body(0x162a9a0, 0x162ab02, [(0, 2**32)])
for pc, op in {
    0x154ce59:'je 0x154cfbe', 0x154ceb1:'cmovae rcx, rax',
    0x154ceb8:'cmovne rcx, rax', 0x154cf57:'je 0x154cf7e',
    0x154cf77:'setl dl', 0x154cf9e:'setl dl', 0x154cfa9:'setb dl',
    0x154cfb4:'jb 0x154cfbe', 0x154cfc6:'mov dword ptr [rbx + 8], eax',
    0x154cfcc:'mov qword ptr [rbx], rax', 0x154cfcf:'mov al, 1',
}.items():
    assert f'{timer[pc].mnemonic} {timer[pc].op_str}' == op, hex(pc)
limit = timer[0x154cea4].operands[1].imm
unit = timer[0x154ce90].operands[1].imm
assert (limit, unit) == (2**63 - 1, 10**9)
leaps = read(rip(date[0x1629143]), 401)
flags = read(rip(date[0x1629269]), 400)
starts = [365*k + x for k, x in enumerate(leaps)]
maximum = struct.unpack('<iII', read(rip(timer[0x154cf86]), 12))
print('leaps', leaps.hex(), 'flags', flags.hex(), 'fallback', maximum)
assert maximum == (0x7fffd6de, 86399, unit - 1)


def sample(day, sec, ns):
    cycle, rem = divmod(day, starts[-1])
    k = bisect.bisect_right(starts, rem) - 1
    year = cycle * 400 + k
    if year > 262142:
        return maximum
    return (year << 13 | (rem - starts[k] + 1) << 4 | flags[k], sec, ns)


def deadline(day, ns, delta):
    whole, frac = divmod(delta, unit)
    if ns >= unit and (whole or ns + frac >= 2 * unit):
        ns -= unit
    extra, nanos = divmod(ns + frac, unit)
    if ns >= unit:
        extra, nanos = 0, ns + frac
    days, seconds = divmod(86399 + whole + extra, 86400)
    return day + days, seconds, nanos


data = bytearray()
expected = bytearray()
mutants = [0, 0, 0, 0]
pack = struct.Struct('<iII').pack


def emit(interval, prev, now, end, unclamped):
    data.extend(struct.pack('<d', interval) + pack(*prev) + pack(*now))
    fire = end is None or end < now
    expected.append(fire)
    expected.extend(pack(*(now if fire else prev)))
    if end is not None:
        mutants[0] += end == now
        mutants[1] += ((end[0] & 0xffffffff) < (now[0] & 0xffffffff)) != fire and end[0] != now[0]
        mutants[2] += (unclamped < now) != fire
    mutants[3] += fire and now != prev


for year in [*range(-400, 401), -262143, 262141, 262142]:
    cycle, k = divmod(year, 400)
    day = cycle * starts[-1] + starts[k+1] - 1
    emit(-1., (0, 0, 0), sample(day, 1, 0), None, None)
    for ns in [900000000, 1900000000]:
        prev = sample(day, 86399, ns)
        for interval in [0., 1e-10, 1e-9, 0.1, 1/1024, 1.25, 86400., 2.**35, 2.**60]:
            raw = round(Fraction(interval) * unit)
            d, s, n = deadline(day, ns, min(limit, raw))
            end = sample(d, s, n)
            other = sample(*deadline(day, ns, raw))
            for now in [prev, end, sample(d, s, n + 1), sample(day+1, 0, 0)]:
                emit(interval, prev, now, end, other)
print('cases', len(data)//32, digest(data), 'mutants', mutants)
assert all(mutants)
with tempfile.TemporaryDirectory() as tmp:
    lib = Path(tmp) / 'libnode115_claim_rewards.rlib'
    exe = Path(tmp) / 'probe'
    for opt in ['-Copt-level=0', '-O']:
        args = ['rustc', '--edition=2024', opt]
        run(*args, '--crate-name=node115_claim_rewards', '--crate-type=lib',
            'src/node115-claim-rewards/lib.rs', '-o', lib)
        run(*args, here/'probe.rs', '--extern', f'node115_claim_rewards={lib}', '-o', exe)
        output = subprocess.check_output([exe], input=data)
        assert output == expected
        print(opt, len(output)//13, 'matched', digest(output))
