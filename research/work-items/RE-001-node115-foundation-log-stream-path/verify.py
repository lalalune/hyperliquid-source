"""Re-derive the static claims of this packet from node #115 (never executed). Exit 1 on any mismatch.

    python3 -B verify.py
"""
import hashlib
import re
import struct
import sys
from pathlib import Path

from capstone import CS_ARCH_X86, CS_MODE_64, Cs

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-012-node115-state-encoders'))
import engine  # noqa: E402

EXPECTED_OFFLINE_LOG_EXACT = ['$ rebuild.py --build work/r8/lsp2 --write', 'registered 2 windows, 440 bytes', '{"bytes": 440, "callees_equal_size": 4, "callees_other_size": 1, "callees_unsized": 2, "functions": 2, "literal_operands_equal": 3, "raw_equal_bytes": 368}', 'negative controls rejected: 5', '$ rebuild.py --build work/r8/lsp2   (second clean build)', 'build reproduces the stored result', '{"bytes": 440, "callees_equal_size": 4, "callees_other_size": 1, "callees_unsized": 2, "functions": 2, "literal_operands_equal": 3, "raw_equal_bytes": 368}', 'negative controls rejected: 5']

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


def check(what, ok):
    print(('ok   ' if ok else 'FAIL ') + what)
    if not ok:
        failures.append(what)


def insns(start):
    return {x.address: x for x in md.disasm(image.body(start), start)}


def rip(x):
    sign, value = re.search(r'rip ([+-]) (0x[0-9a-f]+)', x.op_str).groups()
    return x.address + x.size + (1 if sign == '+' else -1) * int(value, 16)


def text(x):
    return f'{x.mnemonic} {x.op_str}'


def callers(callee):
    sec = next(s for s in image.sections if s['name'] == '.text')
    lo, hi, base = sec['offset'], sec['offset'] + sec['size'], sec['address'] - sec['offset']
    return [base + lo + m.start() for m in re.finditer(rb'\xe8', data[lo:hi])
            if base + lo + m.start() + 5 + struct.unpack_from('<i', data, lo + m.start() + 1)[0] == callee]


path, builder, display, names, day = (insns(a) for a in (0x15ae430, 0x15a3b90, 0x16035e0, 0x15eadd0, 0x150ce90))
check('0x15ae430 has exactly four direct callers, all in 0x15a3b90',
      callers(0x15ae430) == [0x15a3f5f, 0x15a401e, 0x15a4263, 0x15a431c] and all(a in builder for a in callers(0x15ae430)))
check('the first argument is the settings field at +0x30, or 0 when its capacity word is 1 << 63',
      [text(builder[a]) for a in (0x15a3c34, 0x15a3c38, 0x15a3c3a, 0x15a3c3e, 0x15a3c42)] ==
      ['lea rdx, [rsi + 0x30]', 'xor edi, edi', 'cmp rdi, qword ptr [rsi + 0x30]', 'cmovo rdx, rdi', 'mov qword ptr [rsp + 0x1a8], rdx'])
check('format templates: one argument; three arguments joined by "/"',
      image.at(rip(path[0x15ae465]), 2) == b'\xc0\x00' and image.at(rip(path[0x15ae4e4]), 8) == b'\xc0\x01/\xc0\x01/\xc0\x00')
slots = {0x15ae459: 0x16035e0, 0x15ae476: 0x141e3a0, 0x15ae491: 0x141cc40, 0x15ae4d8: 0x150ce90, 0x15ae4f5: 0x141e3a0}
check('GOT operands: LogLevel Display, format_inner, str::to_lowercase, Day Display, format_inner',
      all(image.slots[rip(path[a])] == t for a, t in slots.items()))
check('without a directory the 24-byte filename moves to the result',
      [text(path[a]) for a in (0x15ae53f, 0x15ae543, 0x15ae547, 0x15ae54a)] ==
      ['mov rax, qword ptr [rbx + 0x10]', 'mov qword ptr [r14 + 0x10], rax', 'movups xmm0, xmmword ptr [rbx]', 'movups xmmword ptr [r14], xmm0'])
check('0x16035e0 formats its argument through 0x15eadd0', rip(display[0x16035f0]) == 0x15eadd0)
lengths, offsets = rip(names[0x15eadd6]), rip(names[0x15eade1])
found = [image.at(offsets + struct.unpack('<i', image.at(offsets + 4 * i, 4))[0], struct.unpack('<Q', image.at(lengths + 8 * i, 8))[0]).decode()
         for i in range(4)]
check('0x15eadd0 names the four log levels, not the 13 crates of its body twin 0x1534270', found == ['Error', 'Warn', 'Info', 'Debug'])
check('0x150ce90 formats the date with %Y%m%d', image.at(rip(day[0x150ceb2]), 6) == b'%Y%m%d' and text(day[0x150cebe]) == 'mov qword ptr [rsp + 0x38], 6')
print('directories below custom_dir:', ' '.join(n.lower() for n in found))
sys.exit(bool(failures))
