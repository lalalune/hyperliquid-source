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

EXPECTED_OFFLINE_LOG_EXACT = ['$ rebuild.py --build DIR --write', 'registered 6 windows, 1864 bytes', '{"bytes": 1864, "callees_equal_size": 10, "callees_other_size": 10, "callees_unsized": 12, "functions": 6, "literal_operands_equal": 2, "raw_equal_bytes": 1612}', 'negative controls rejected: 5', '$ rebuild.py --build DIR   (second clean build)', 'build reproduces the stored result', '{"bytes": 1864, "callees_equal_size": 10, "callees_other_size": 10, "callees_unsized": 12, "functions": 6, "literal_operands_equal": 2, "raw_equal_bytes": 1612}', 'negative controls rejected: 5']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
    raise AssertionError('offline.log exact mismatch')


SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
data = engine.S.NODE.read_bytes()
assert hashlib.sha256(data).hexdigest() == SHA
image, md, failures = engine.Image(data), Cs(CS_ARCH_X86, CS_MODE_64), []
starts = sorted(image.ends)


def check(what, ok):
    print(('ok   ' if ok else 'FAIL ') + what)
    if not ok:
        failures.append(what)


def insns(start):
    return {x.address: x for x in md.disasm(image.body(start), start)}


def text(x):
    return f'{x.mnemonic} {x.op_str}'


def rip(x):
    sign, value = re.search(r'rip ([+-]) (0x[0-9a-f]+)', x.op_str).groups()
    return x.address + x.size + (1 if sign == '+' else -1) * int(value, 16)


def callers(callee):
    """Functions that hold a direct call or tail jump to callee."""
    sec = next(s for s in image.sections if s['name'] == '.text')
    lo, hi, base = sec['offset'], sec['offset'] + sec['size'], sec['address'] - sec['offset']
    at = [base + lo + m.start() for m in re.finditer(rb'(?=[\xe8\xe9])', data[lo:hi - 4])
          if base + lo + m.start() + 5 + struct.unpack_from('<i', data, lo + m.start() + 1)[0] == callee]
    return {starts[bisect.bisect(starts, a) - 1] for a in at}


check('direct callers, first copy', [callers(a) for a in (0x158c120, 0x1589ff0, 0x1589e80)] ==
      [{0x1588cf0, 0x158cdc0}, {0x158c120, 0x158cdc0}, {0x1589ff0, 0x158cdc0, 0x1585050}])
check('direct callers, second copy', [callers(a) for a in (0x15ad750, 0x15aaf10, 0x15aaca0)] ==
      [{0x15a6680}, {0x15ad750, 0x15a6680}, {0x15aaf10, 0x15a6680, 0x15a0890}])

# 0x158cdc0 keeps the sender future inlined on its frame at rsp + 0x1e8, so the retry future (+0x1c0) is at rsp + 0x3a8.
poll = insns(0x158cdc0)
check('0x158cdc0 drops the sender state at rsp + 0x1e8 and the retry state at rsp + 0x3a8',
      text(poll[0x158ce82]) == 'lea r12, [rsp + 0x1e8]' and text(poll[0x158df99]) == 'mov rdi, r12'
      and text(poll[0x158def3]) == 'lea rdi, [rsp + 0x3a8]')
name, first, second = (rip(poll[a]) for a in (0x158de1b, 0x158ddb6, 0x158ddc0))
delays = struct.unpack('<4d', image.at(first, 16) + image.at(second, 16))
check('the retry future starts with a four-element Vec<f64>, three references and an 11-byte name',
      [text(poll[a]) for a in (0x158ddcb, 0x158dddf, 0x158de2a, 0x158de36)] ==
      ['mov qword ptr [rsp + 0x3a8], 4', 'mov qword ptr [rsp + 0x3b8], 4', 'mov qword ptr [rsp + 0x3e0], 0xb', 'mov byte ptr [rsp + 0x448], 0'])
check('the delay is stored in the retry state at +0x98 and in the sleep state at +0 and +8',
      [text(poll[a]) for a in (0x158e099, 0x158e0a2, 0x158e0b3)] ==
      [f'movsd qword ptr [rsp + {at}], xmm0' for at in ('0x440', '0x450', '0x458')])
request = insns(0x1585050)
check('0x1585050 keeps the request state at +0x120, the timeout state at +0x118 and the timed state at +0x112',
      [text(request[a]) for a in (0x15855d1, 0x15855d8, 0x15855df)] ==
      [f'mov byte ptr [rbx + {at}], 3' for at in ('0x112', '0x118', '0x120')])
print('retry name:', image.at(name, 11).decode())
print('delays in seconds:', *delays)
sys.exit(bool(failures))
