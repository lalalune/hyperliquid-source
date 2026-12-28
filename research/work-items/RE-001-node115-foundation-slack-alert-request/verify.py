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

EXPECTED_OFFLINE_LOG_EXACT = ['build reproduces the stored result', '{"bytes": 5055, "callees_equal_size": 52, "callees_other_size": 4, "callees_unsized": 12, "functions": 3, "literal_operands_equal": 24, "raw_equal_bytes": 4432, "relaxed_tls_sites": 4}', 'negative controls rejected: 16']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
    raise AssertionError('offline.log exact mismatch')


data = engine.S.NODE.read_bytes()
assert hashlib.sha256(data).hexdigest() == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
image, md, failures = engine.Image(data), Cs(CS_ARCH_X86, CS_MODE_64), []
starts = sorted(image.ends)


def check(what, ok):
    print(('ok   ' if ok else 'FAIL ') + what)
    if not ok:
        failures.append(what)


def insns(start):
    return [(x.address - start, f'{x.mnemonic} {x.op_str}', x) for x in md.disasm(image.body(start), start)]


def rip(x):
    sign, value = re.search(r'rip ([+-]) (0x[0-9a-f]+)', x.op_str).groups()
    return x.address + x.size + (1 if sign == '+' else -1) * int(value, 16)


sec = next(s for s in image.sections if s['name'] == '.text')
lo, hi, base = sec['offset'], sec['offset'] + sec['size'], sec['address'] - sec['offset']


def callers(callee):
    at = [base + lo + m.start() for m in re.finditer(rb'(?=[\xe8\xe9])', data[lo:hi - 4])
          if base + lo + m.start() + 5 + struct.unpack_from('<i', data, lo + m.start() + 1)[0] == callee]
    return [starts[bisect.bisect(starts, a) - 1] for a in at]


check('0x1585050 has two call sites, both in 0x158cdc0', callers(0x1585050) == [0x158cdc0] * 2)
check('0x15a0890 has two call sites, both in 0x15a6680', callers(0x15a0890) == [0x15a6680] * 2)
check('0x15d6fd0 has one direct caller, 0x155fa10', callers(0x15d6fd0) == [0x155fa10])
for start in (0x1585050, 0x15a0890):
    body = insns(start)
    constants = [(at, text) for at, text, x in body if re.fullmatch(r'mov r1[0-5], 0xffffffffffffeed0', text)]
    check(f'{start:#x} loads the thread-pointer offset -0x1130 as an immediate at two places', len(constants) == 2)
    if True:
        seconds = [struct.unpack('<d', image.at(rip(x), 8))[0] for _, text, x in body if text.startswith('movsd xmm0, qword ptr [rip')]
        check(f'{start:#x} loads the timeout 10.0', seconds == [10.0])
    strings = [image.at(rip(x), 56) for _, text, x in body if text.startswith('lea') and 'rip' in text]
    for want in (b'https://slack.com/api/chat.postMessage', b'Authorization', b'content-type', b'application/json', b'slack alert request'):
        check(f'{start:#x} refers to {want.decode()}', any(s.startswith(want) for s in strings))
thread = [text for _, text, _ in insns(0x155fa10)]
print('0x155fa10:', '; '.join(thread))
sys.exit(bool(failures))
