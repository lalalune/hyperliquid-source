"""Re-derive the static claims of this packet from node #115 (never executed). Exit 1 on any mismatch.

    python3 -B verify.py
"""
import bisect
import hashlib
import re
import struct
import sys
from pathlib import Path

from capstone import CS_ARCH_X86, CS_MODE_64, Cs

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-012-node115-state-encoders'))
import engine  # noqa: E402

data = engine.S.NODE.read_bytes()
assert hashlib.sha256(data).hexdigest() == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
image, md, failures = engine.Image(data), Cs(CS_ARCH_X86, CS_MODE_64), []
starts = sorted(image.ends)
sec = next(s for s in image.sections if s['name'] == '.text')
lo, hi, base = sec['offset'], sec['offset'] + sec['size'], sec['address'] - sec['offset']


def check(what, ok):
    print(('ok   ' if ok else 'FAIL ') + what)
    if not ok:
        failures.append(what)


def insns(start):
    return [(x, f'{x.mnemonic} {x.op_str}') for x in md.disasm(image.body(start), start)]


def rip(x):
    match = re.search(r'rip ([+-]) (0x[0-9a-f]+)', x.op_str)
    if match is None:
        raise ValueError('no RIP displacement')
    sign, value = match.groups()
    return x.address + x.size + (1 if sign == '+' else -1) * int(value, 16)


def callers(callee):
    at = [base + lo + m.start() for m in re.finditer(rb'(?=[\xe8\xe9])', data[lo:hi - 4])
          if base + lo + m.start() + 5 + struct.unpack_from('<i', data, lo + m.start() + 1)[0] == callee]
    return [starts[bisect.bisect(starts, a) - 1] for a in at]


BLOCK_ON, GLUE = 0x15d6fd0, 0x15d88a0
check('0x15d6fd0 is a whole function of 5239 bytes', image.ends.get(BLOCK_ON) == BLOCK_ON + 5239)
check('0x15d88a0 is a whole function of 713 bytes', image.ends.get(GLUE) == GLUE + 713)
check('0x15d6fd0 has one direct caller, 0x155fa10', callers(BLOCK_ON) == [0x155fa10])
check('0x15d88a0 has five call sites, all in 0x15d6fd0', callers(GLUE) == [BLOCK_ON] * 5)
body = insns(BLOCK_ON)
text = [t for _, t in body]
calls = [int(t[7:], 16) for t in text if re.fullmatch(r'call 0x[0-9a-f]+', t)]
for callee, what in ((0x158cdc0, 'the alert poll copy with the parked-thread loop'), (0x15a6680, 'the other alert poll copy'),
                     (0x158f270, 'the small parked-thread loop')):
    check(f'0x15d6fd0 calls {callee:#x}, {what}', callee in calls)
check('0x158f270 and 0x15d6fd0 are the only callers of 0x15a6680', set(callers(0x15a6680)) == {0x158f270, BLOCK_ON})
check('0x15d6fd0 is the only caller of 0x158cdc0', set(callers(0x158cdc0)) == {BLOCK_ON})
for value, register in ((-0x1130, 'r14'), (-0x428, 'rax')):
    want = f'mov {register}, {value & 0xffffffffffffffff:#x}'
    check(f'0x15d6fd0 loads the thread-pointer offset {value:#x} into {register} as an immediate once', text.count(want) == 1)
strings = [image.at(rip(x), 80) for x, t in body if t.startswith('lea') and 'rip' in t]
for want in (b'tokio_run', b'reached max `enter` depth', b'Failed to `Enter::block_on`', b'failed to park thread', b'core missing',
             b'a spawned task panicked and the runtime is configured to shut down on unhandled panic',
             b'Cannot start a runtime from within a runtime.'):
    check(f'0x15d6fd0 refers to {want.decode()!r}', any(s.startswith(want[:80]) for s in strings))
check('0x15d6fd0 refers to tokio_run at two places', sum(s.startswith(b'tokio_run') for s in strings) == 2)
sys.exit(bool(failures))
