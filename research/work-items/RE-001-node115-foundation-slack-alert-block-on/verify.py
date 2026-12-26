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

EXPECTED_OFFLINE_LOG_EXACT = ['{"bytes": 5952, "callees_equal_size": 30, "callees_other_size": 21, "callees_unsized": 4, "functions": 2, "literal_operands_equal": 18, "raw_equal_bytes": 5119, "relaxed_tls_sites": 2}', 'negative controls rejected: 14']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'

EXPECTED_PACKET_JSON_EXACT = {'id': 'i3906-sab', 'shard': 'research/byte-windows/foundation-slack-alert-block-on.json', 'hyper_patch': 'research/work-items/RE-009-node115-http-client-new/harness/hyper-fork.patch', 'crates': {'hyper-0.14.16': 'b7ec3e62bdc98a2f0393a5048e4c30ef659440ea6e0e572965103e72bd836f55', 'hyper-tls-0.5.0': 'd6183ddfa99b85da61a140bea0efc93fdf56ceaa041b37d553518030827f9905'}, 'configurations': [{'name': 'units-6', 'units': 6, 'functions': ['0x15d6fd0', '0x15d88a0']}], 'rules': [{'symbol': 'lu\\d+block_on', 'label': 'lu::block_on for the Slack alert thread: builds a tokio runtime and blocks on the future', 'component': 'foundation'}, {'symbol': 'drop_in_place.*slack_alert\\.\\.job', 'label': 'drop glue of the async block the Slack alert thread blocks on', 'component': 'foundation'}]}

def packet_json_exact_mismatch(value):
    return None if value == EXPECTED_PACKET_JSON_EXACT else 'packet.json'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
    raise AssertionError('offline.log exact mismatch')
if packet_json_exact_mismatch(_exact_json.load(open(_exact_dir / 'packet.json'))):
    raise AssertionError('packet.json exact mismatch')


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
    sign, value = re.search(r'rip ([+-]) (0x[0-9a-f]+)', x.op_str).groups()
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
