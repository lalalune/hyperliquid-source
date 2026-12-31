#!/usr/bin/env python3
"""RE-012: the #115 startup warnings "using root node ips" and "using validator node ips" (node #115).

The pinned ELF is read as data and never executed. tools/x86_115.Machine interprets selected #115
functions over synthetic memory.

Static checks (capstone, linear ranges):
1. Three sites print a warning through slot 0x64e0ae8 (RELATIVE to 0x5c9b830, std::io::_print, as
   RE-012-i11358-print-address records) with a template in rdi and a 16-byte argument array in rsi:
   - root arm 0x2ade011..0x2ade12d (FDE 0x2adce40): template 0x43099f, four arguments formatted by
     0x2e41fb0 (time), 0x24a7c50 (label), 0x2600610 (message) and 0x2600010 (the root list at r15);
   - validator arm 0x2ade353..0x2ade44f (same FDE): template 0x43460d, the first three formatters;
   - local restore 0x2cc2f4c..0x2cc306a (FDE 0x2cc1120): template 0x43460d, the first three.
   Each message argument points at a (pointer, length << 1 | 1) pair: a literal fmt::Arguments.
   Each site reads the clock through slot 0x64e0990 and builds the time from the 22-byte format
   "%Y-%m-%dT%H:%M:%S%.3fZ" (0x605523, or its copy 0x60eb8a in the local restore). The label
   argument is the (pointer, length) pair returned through slot 0x64e11d0 in the root arm, and a
   copy of the pair at 0x64f0198 in the other two when [0x64f01a8] is 0.
2. core::fmt::write 0x1680500 (slot 0x64df6f0) reads a template byte by byte: 0 ends it, a byte
   below 0x80 is the length of the literal that follows, 0x80 is followed by a 16-bit length and
   the literal, and 0xc0 formats the next argument with the default options 0x60000020. An odd
   argument word is a literal (pointer, length << 1 | 1). Decoding both templates gives
   "{} WARN >>> {} @@ {} @@ [root_node_ips: {}]\n\n" and "{} WARN >>> {} @@ {}\n\n".
3. 0x2600010 and 0x2600610 are the 10,000-byte LimitedDisplay adapter: writer (formatter, 0x2710)
   with vtable 0x6433888 (write_str 0x14cd3b0), template 0x43b857 ("{}"), inner formatter 0x22f4960
   (the root list) or slot 0x64e0120 (RELATIVE 0x1688720, fmt::Arguments), then "[...]" (0x5f2605,
   5 bytes) when the budget is spent.

Interpretation: 0x1680500 runs over each template from its own bytes. The output writer is a hook
that collects the bytes. The time and the label are inputs: hooks in their argument slots write
"T" and "hl-node". The message and the root list are #115 values formatted by #115 code
(0x2600610, 0x1688720, 0x2600010, 0x22f4960, the entry formatter 0x26a0fe0 and the Ipv4Addr
Display 0x16885f0 behind 0x25eade0). Each case's line is compared with cases.jsonl, which
src/node-runtime/tests/startup_ip_warnings.rs replays against the model.

    python3 research/work-items/RE-012-node115-startup-ip-warnings/verify.py [--write]
"""
import copy
import json
import re
import sys
from pathlib import Path

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
import x86_115 as x  # noqa: E402  shared #115 image reader and interpreter, used read-only
from x86_115 import HEAP_BASE, RAX, RCX, RDI, RDX, RSI  # noqa: E402

CASES = HERE / 'cases.jsonl'
PRINT_SLOT, PRINT = 0x64e0ae8, 0x5c9b830
WRITE_SLOT, WRITE = 0x64df6f0, 0x1680500
TIME_FMT, LABEL_FMT, MESSAGE_FMT, LIST_FMT = 0x2e41fb0, 0x24a7c50, 0x2600610, 0x2600010
ROOT_TEMPLATE, PLAIN_TEMPLATE, ONE = 0x43099f, 0x43460d, 0x43b857
LIMITED_VTABLE, LIMITED_WRITE = 0x6433888, 0x14cd3b0
LIST_DEBUG, ARGUMENTS_DISPLAY, ENTRY_DEBUG, ENTRY_FIELD, IPV4_DISPLAY = (
    0x22f4960, 0x1688720, 0x26a0fe0, 0x25eade0, 0x16885f0)
# The functions the interpreted runs call. Each is an exact FDE start; the run halts on any other
# call target. 0x16885f0 is reached by the tail jump of 0x25eade0.
REAL = {
    WRITE: 'core::fmt::write (template interpreter)',
    MESSAGE_FMT: 'LimitedDisplay adapter over the message',
    LIST_FMT: 'LimitedDisplay adapter over the root list',
    ARGUMENTS_DISPLAY: 'fmt::Arguments Display',
    LIST_DEBUG: 'root list Debug',
    LIMITED_WRITE: 'LimitedDisplay writer write_str (vtable 0x6433888 +0x18)',
    0x167e150: 'list entry step (from 0x22f49e2)',
    ENTRY_DEBUG: '<&NodeIp as Debug>::fmt',
    ENTRY_FIELD: 'field formatter, jumps through 0x64e1068 to 0x16885f0',
    0x1686ad0: 'u8 Display (from the Ipv4Addr template)',
    0x167e9d0: 'Formatter::pad_integral',
    0x1686260: 'pad_integral prefix writer',
}
SITES = {
    'root arm': {'range': (0x2ade011, 0x2ade12d), 'fde': 0x2adce40, 'args': 0x80, 'template': ROOT_TEMPLATE,
                 'message': (0x6059d3, 'using root node ips'), 'label': 'rsp + 0x140',
                 'formatters': [TIME_FMT, LABEL_FMT, MESSAGE_FMT, LIST_FMT],
                 'pins': {0x2ade011: 'lea rdi, [rsp + 0x80]', 0x2ade019: 'call qword ptr [0x64e0990]',
                          0x2ade044: 'lea rax, [0x605523]', 0x2ade050: 'mov qword ptr [rsp + 0x48], 0x16',
                          0x2ade06b: 'call qword ptr [0x64e11d0]', 0x2ade071: 'mov qword ptr [rsp + 0x140], rax',
                          0x2ade079: 'mov qword ptr [rsp + 0x148], rdx', 0x2ade0a4: 'mov qword ptr [rsp + 0x80], r14'}},
    'validator arm': {'range': (0x2ade353, 0x2ade44f), 'fde': 0x2adce40, 'args': 0x80, 'template': PLAIN_TEMPLATE,
                      'message': (0x605a0b, 'using validator node ips'), 'label': 'rsp + 0x140',
                      'formatters': [TIME_FMT, LABEL_FMT, MESSAGE_FMT],
                      'pins': {0x2ade353: 'lea rdi, [rsp + 0x80]', 0x2ade35b: 'call qword ptr [0x64e0990]',
                               0x2ade386: 'lea rax, [0x605523]', 0x2ade392: 'mov qword ptr [rsp + 0x48], 0x16',
                               0x2ade3ad: 'mov eax, dword ptr [0x64f01a8]', 0x2ade3b5: 'jne 0x2ade57f',
                               0x2ade3bb: 'movups xmm0, xmmword ptr [0x64f0198]',
                               0x2ade3c2: 'movups xmmword ptr [rsp + 0x140], xmm0',
                               0x2ade3e5: 'mov qword ptr [rsp + 0x80], r14'}},
    'local restore': {'range': (0x2cc2f4c, 0x2cc306a), 'fde': 0x2cc1120, 'args': 0x7d0, 'template': PLAIN_TEMPLATE,
                      'message': (0x60ee87, 'using validator node ips'), 'label': 'rsp + 0x730',
                      'formatters': [TIME_FMT, LABEL_FMT, MESSAGE_FMT],
                      'pins': {0x2cc2f4c: 'lea rdi, [rsp + 0x7d0]', 0x2cc2f54: 'call qword ptr [0x64e0990]',
                               0x2cc2f95: 'lea rax, [0x60eb8a]', 0x2cc2fa4: 'mov qword ptr [rsp + 0x168], 0x16',
                               0x2cc2fc8: 'mov eax, dword ptr [0x64f01a8]', 0x2cc2fd0: 'jne 0x2cc3e01',
                               0x2cc2fd6: 'movups xmm0, xmmword ptr [0x64f0198]',
                               0x2cc2fdd: 'movups xmmword ptr [rsp + 0x730], xmm0',
                               0x2cc3000: 'mov qword ptr [rsp + 0x7d0], rbx'}},
}
TIME_FORMATS = {0x605523: b'%Y-%m-%dT%H:%M:%S%.3fZ', 0x60eb8a: b'%Y-%m-%dT%H:%M:%S%.3fZ'}
H_STR, H_CHAR, H_FMT, H_TIME, H_LABEL = (0x7e0000000000 + 0x10 * i for i in range(5))
BUDGET = 10_000


class Reject(Exception):
    pass


def require(ok, check, detail=''):
    if not ok:
        raise Reject(f'{check}: {detail}' if detail else check)


MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
RIP = re.compile(r'rip ([+-]) (0x[0-9a-f]+)')


def decode(image, start, end):
    """Instructions of [start, end) as {va: text}, with rip-relative operands made absolute."""
    at = image.offset(start)
    rows, stop = {}, start
    for i in MD.disasm(bytes(image.blob[at:at + end - start]), start):
        text = i.op_str
        m = RIP.search(text)
        if m:
            disp = int(m.group(2), 16) * (1 if m.group(1) == '+' else -1)
            text = RIP.sub('%#x' % (i.address + i.size + disp), text)
        rows[i.address] = (i.mnemonic + ' ' + text).strip()
        stop = i.address + i.size
    require(stop == end, 'decode', f'{start:#x}..{end:#x} stops at {stop:#x}')
    return rows


def expect(rows, check, pins):
    for va, text in pins.items():
        require(rows.get(va) == text, check, f'{va:#x} is {rows.get(va)!r}, expected {text!r}')


def data(image, va, size):
    at = image.offset(va)
    return bytes(image.blob[at:at + size])


def stack_stores(rows):
    """Every 'mov qword ptr [rsp + off], value' as {off: value}; a value loaded into rax by the
    instruction just before ('lea rax, [x]') is reported as x."""
    out, previous = {}, None
    for va in sorted(rows):
        text = rows[va]
        m = re.fullmatch(r'mov qword ptr \[rsp \+ (0x[0-9a-f]+)\], (\w+)', text)
        if m:
            value = m.group(2)
            if value == 'rax' and previous:
                lea = re.fullmatch(r'lea rax, \[(.+)\]', previous)
                value = lea.group(1) if lea else value
            out[int(m.group(1), 16)] = value
        previous = text
    return out


def site(image, name, spec):
    start, end = spec['range']
    rows = decode(image, start, end)
    require(image.fde(start)[0] == spec['fde'] == image.fde(end - 1)[0], name, 'FDE')
    expect(rows, name, spec['pins'])
    stores = stack_stores(rows)
    base = spec['args']
    count = len(spec['formatters'])
    found = [stores.get(base + 16 * i + 8) for i in range(count)]
    require(found == [f'{f:#x}' for f in spec['formatters']], name, f'formatters {found}')
    require(stores.get(base + 16 * count + 8) is None, name, 'an extra argument')
    require(stores.get(base + 0x10) == spec['label'], name, f'label argument {stores.get(base + 0x10)}')
    # The message argument points at a (pointer, length << 1 | 1) pair.
    slot = stores.get(base + 0x20)
    m = re.fullmatch(r'rsp \+ (0x[0-9a-f]+)', slot or '')
    require(m, name, f'message argument {slot}')
    pair = int(m.group(1), 16)
    pointer, text = spec['message']
    require(stores.get(pair) == f'{pointer:#x}', name, f'message pointer {stores.get(pair)}')
    require(stores.get(pair + 8) == hex(len(text) << 1 | 1), name, f'message length word {stores.get(pair + 8)}')
    require(data(image, pointer, len(text)) == text.encode(), name, 'message text')
    calls = [va for va, t in rows.items() if t.startswith('call')]
    tail = [rows[va] for va in sorted(rows)[-3:]]
    require(tail == [f'lea rdi, [{spec["template"]:#x}]', f'lea rsi, [rsp + {base:#x}]',
                     f'call qword ptr [{PRINT_SLOT:#x}]'], name, f'print call {tail}')
    if name == 'root arm':
        # The list argument is a pointer to the list: [rsp+0x120] = r15 (the copy at rsp+0xe0).
        require(stores.get(base + 0x30) == 'rsp + 0x120' and stores.get(0x120) == 'r15', name,
                f'list argument {stores.get(base + 0x30)} {stores.get(0x120)}')
    return {'template': f'{spec["template"]:#x}', 'message': text, 'calls': len(calls)}


def template_text(image, va):
    """Decode a template with the grammar of 0x1680500; return (format string, argument count)."""
    out, count, at = [], 0, va
    while True:
        byte = data(image, at, 1)[0]
        if byte == 0:
            return ''.join(out), count
        if byte < 0x80:
            out.append(data(image, at + 1, byte).decode())
            at += 1 + byte
        elif byte == 0x80:
            size = int.from_bytes(data(image, at + 1, 2), 'little')
            out.append(data(image, at + 3, size).decode())
            at += 3 + size
        elif byte == 0xc0:
            out.append('{}')
            count += 1
            at += 1
        else:
            raise Reject(f'template: {va:#x} has argument flags {byte:#x} at {at:#x}')


def derive_static(image):
    facts = {}
    relative = image.relative()
    require(relative.get(PRINT_SLOT) == PRINT, 'print slot', f'{relative.get(PRINT_SLOT)}')
    require(relative.get(WRITE_SLOT) == WRITE, 'write slot', f'{relative.get(WRITE_SLOT)}')
    for va, text in TIME_FORMATS.items():
        require(data(image, va, len(text)) == text, 'time format', f'{va:#x}')
    for name, spec in SITES.items():
        facts[name] = site(image, name, spec)

    # The template grammar of core::fmt::write.
    require(image.exact_fde(WRITE)[0] == WRITE, 'grammar', 'FDE')
    grammar = decode(image, WRITE, 0x16806c0)
    expect(grammar, 'grammar', {
        0x1680511: 'mov rbx, rcx',
        0x1680514: 'mov r13, rdx',
        0x168051a: 'test bl, 1',
        0x168051d: 'jne 0x168068b',
        0x1680523: 'movzx eax, byte ptr [r13]',
        0x1680528: 'test al, al',
        0x168052a: 'je 0x16806ab',
        0x1680534: 'mov rcx, qword ptr [rsi + 0x18]',
        0x1680560: 'lea r12, [r13 + 1]',
        0x1680564: 'movzx r15d, al',
        0x168056a: 'js 0x1680590',
        0x168056f: 'mov rsi, r12',
        0x1680572: 'mov rdx, r15',
        0x1680575: 'call qword ptr [rbp - 0x58]',
        0x1680580: 'add r12, r15',
        0x1680590: 'cmp al, 0x80',
        0x1680592: 'je 0x16805b5',
        0x1680594: 'cmp r15d, 0xc0',
        0x168059b: 'jne 0x16805dc',
        0x16805a8: 'mov qword ptr [rbp - 0x38], 0x60000020',
        0x16805b5: 'movzx r15d, word ptr [r13 + 1]',
        0x16805ba: 'lea rsi, [r13 + 3]',
        0x168065e: 'mov rdi, qword ptr [rbx + rax]',
        0x1680666: 'call qword ptr [rbx + rax + 8]',
        0x168068b: 'shr rbx, 1',
    })
    templates = {}
    for va, want, n in ((ROOT_TEMPLATE, '{} WARN >>> {} @@ {} @@ [root_node_ips: {}]\n\n', 4),
                        (PLAIN_TEMPLATE, '{} WARN >>> {} @@ {}\n\n', 3), (ONE, '{}', 1)):
        text, count = template_text(image, va)
        require((text, count) == (want, n), 'template', f'{va:#x} decodes to {text!r} with {count} arguments')
        templates[f'{va:#x}'] = text
    facts['templates'] = templates

    # The two LimitedDisplay adapters. The message adapter loads its inner formatter from slot 0x64e0120.
    require(relative.get(0x64e0120) == ARGUMENTS_DISPLAY, 'adapter', 'Arguments Display slot')
    for entry, inner in ((LIST_FMT, f'lea rax, [{LIST_DEBUG:#x}]'), (MESSAGE_FMT, 'mov rax, qword ptr [0x64e0120]')):
        start, end = image.exact_fde(entry)
        require(end - start == 0x78, 'adapter', f'{entry:#x} FDE size {end - start:#x}')
        rows = decode(image, start, end)
        expect(rows, 'adapter', {
            entry + 0x4: 'mov qword ptr [rsp + 8], rsi',
            entry + 0x9: f'mov qword ptr [rsp + 0x10], {BUDGET:#x}',
            entry + 0x12: 'mov qword ptr [rsp + 0x18], rdi',
            entry + 0x17: inner,
            entry + 0x1e: 'mov qword ptr [rsp + 0x20], rax',
            entry + 0x23: f'lea rsi, [{LIMITED_VTABLE:#x}]',
            entry + 0x2a: f'lea rdx, [{ONE:#x}]',
            entry + 0x3b: f'call qword ptr [{WRITE_SLOT:#x}]',
            entry + 0x49: 'cmp qword ptr [rsp + 0x10], 0',
            entry + 0x64: 'lea rsi, [0x5f2605]',
            entry + 0x6b: 'mov edx, 5',
            entry + 0x70: 'call qword ptr [rax + 0x18]',
        })
    require(relative.get(LIMITED_VTABLE + 0x18) == LIMITED_WRITE, 'adapter', 'writer vtable write_str')
    require(data(image, 0x5f2605, 5) == b'[...]', 'adapter', 'suffix')
    for entry in REAL:
        require(image.exact_fde(entry)[0] == entry, 'interpreted set', f'{entry:#x} is not an FDE start')
    require(relative.get(0x64e1068) == IPV4_DISPLAY, 'interpreted set', 'Ipv4Addr Display slot')
    return facts


class Run:
    """One interpreter instance: all RELATIVE slots resolved, an output hook writer, input hooks."""

    def __init__(self, image):
        self.m = x.Machine(image)
        self.mem = self.m.memory
        for slot, addend in image.relative().items():
            self.mem.statics[slot] = addend
        self.out = bytearray()
        self.cursor = HEAP_BASE + 0x1000
        self.m.slots = {H_STR: self.write_str, H_CHAR: self.write_char, H_FMT: self.halt,
                        H_TIME: self.fixed(b'T'), H_LABEL: self.fixed(b'hl-node')}
        self.m.real = frozenset(REAL)
        self.m.step_limit = 5_000_000

    def write_str(self, m):
        if m.regs[RDX]:
            self.out.extend(self.mem.bytes_at(m.regs[RSI], m.regs[RDX]))
        m.regs[RAX] = 0

    def write_char(self, m):
        self.out.extend(chr(m.regs[RSI] & 0x1fffff).encode())
        m.regs[RAX] = 0

    def halt(self, m):
        raise x.Halt('write_fmt on the output writer')

    def fixed(self, text):
        def hook(m):
            self.out.extend(text)
            m.regs[RAX] = 0
        return hook

    def place(self, raw):
        at = self.cursor
        self.mem.put_bytes(at, raw)
        self.cursor += (len(raw) + 15) & ~15
        return at


def words(*values):
    return b''.join(v.to_bytes(8, 'little') for v in values)


def line(image, template, message, ips=None):
    """The text 0x1680500 writes for one warning."""
    run = Run(image)
    vtable = run.place(words(0, 0, 1, H_STR, H_CHAR, H_FMT))
    pair = run.place(words(message[0], len(message[1]) << 1 | 1))
    args = [0, H_TIME, 0, H_LABEL, pair, MESSAGE_FMT]
    if ips is not None:
        entries = run.place(b''.join(bytes(ip) for ip in ips) or bytes(8))
        vec = run.place(words(len(ips), entries if ips else 1, len(ips)))
        args += [run.place(words(vec)), LIST_FMT]
    result = run.m.run(WRITE, {RDI: HEAP_BASE + 0x10, RSI: vtable, RDX: template, RCX: run.place(words(*args))})
    require(result & 0xff == 0, 'replay', 'fmt::write reported an error')
    return bytes(run.out).decode()


def entry_cost(ip):
    return len('Ip(%d.%d.%d.%d)' % ip) + 2  # an entry and its separator, or the brackets for the last


def sized(size):
    """A list of four-byte entries whose Debug text is `size` bytes long."""
    big, small = (255, 255, 255, 255), (1, 1, 1, 1)
    for n_small in range(0, 40):
        for middle in (None, (255, 255, 255, 25), (1, 1, 1, 10)):
            rest = size - n_small * entry_cost(small) - (entry_cost(middle) if middle else 0)
            if rest >= 0 and rest % entry_cost(big) == 0:
                ips = [big] * (rest // entry_cost(big)) + ([middle] if middle else []) + [small] * n_small
                if sum(map(entry_cost, ips)) == size:
                    return ips
    raise Reject(f'cases: no list of {size} bytes')


def case_inputs():
    yield 'empty', []
    yield 'one', [(192, 0, 2, 1)]
    yield 'repeat', [(192, 0, 2, 1), (192, 0, 2, 2), (192, 0, 2, 1)]
    yield 'order', [(255, 255, 255, 255), (0, 0, 0, 0), (10, 0, 0, 1)]
    for size in (BUDGET - 1, BUDGET, BUDGET + 1):
        yield f'list-{size}', sized(size)
    yield 'list-1000-entries', [(203, 0, 113, i % 256) for i in range(1000)]
    # Five short entries, then long ones: the piece "Ip" of entry 478 starts at byte 9,999 of the list
    # text, so the writer must cut a piece in two (0x14cd3bf..0x14cd3e2) and keep "I".
    yield 'cut-inside-a-piece', [(1, 1, 1, 1)] * 5 + [(255, 255, 255, 255)] * 500


def dotted(ip):
    return '%d.%d.%d.%d' % ip


def replay(image, only=None):
    out = []
    root = SITES['root arm']['message']
    for name, ips in case_inputs():
        if only is None or name in only:
            out.append({'case': name, 'template': f'{ROOT_TEMPLATE:#x}', 'ips': [dotted(ip) for ip in ips],
                        'line': line(image, ROOT_TEMPLATE, root, ips)})
    for name in ('validator arm', 'local restore'):
        if only is None or name in only:
            out.append({'case': name, 'template': f'{PLAIN_TEMPLATE:#x}', 'ips': None,
                        'line': line(image, PLAIN_TEMPLATE, SITES[name]['message'])})
    return out


def derive(image, only=None, write=False):
    facts = derive_static(image)
    cases = replay(image, only)
    if write:
        CASES.write_text(''.join(json.dumps(c, separators=(',', ':'), sort_keys=True) + '\n' for c in cases))
    stored = [json.loads(row) for row in CASES.read_text().splitlines()]
    if only is not None:
        stored = [c for c in stored if c['case'] in only]
    require(cases == stored, 'replay', 'lines differ from cases.jsonl: ' + ', '.join(
        c['case'] for c, s in zip(cases, stored) if c != s))
    facts['cases'] = len(cases)
    facts['line lengths'] = {c['case']: len(c['line']) for c in cases}
    return facts


def mutated(image, patches):
    blob = bytearray(image.blob)
    for va, raw in patches:
        at = image.offset(va)
        blob[at:at + len(raw)] = raw
    out = copy.copy(image)
    out.blob = bytes(blob)
    out.relative_map = None
    return out


SUBSET = {'repeat', f'list-{BUDGET}', f'list-{BUDGET + 1}', 'cut-inside-a-piece', 'validator arm'}


def controls(image):
    """(name, patches, check expected to reject)."""
    return [
        ('root list formatted as the message', [(0x2ade10c, (MESSAGE_FMT - 0x2ade110).to_bytes(4, 'little', signed=True))],
         'root arm'),
        ('root message length 18', [(0x2ade098, b'\x25')], 'root arm'),
        ('validator arm prints the root template', [(0x2ade43d, (ROOT_TEMPLATE - 0x2ade441).to_bytes(4, 'little', signed=True))],
         'validator arm'),
        ('local restore message one byte later', [(0x2cc2fe8, (0x60ee88 - 0x2cc2fec).to_bytes(4, 'little', signed=True))],
         'local restore'),
        ('template separator " @@ " changed', [(0x43099f + 0x0e, b'#')], 'template'),
        ('template argument with flags', [(0x43460d + 0x12, b'\xc1')], 'template'),
        ('budget 0x2700 in the list adapter', [(0x260001e, b'\x00')], 'adapter'),
        ('entry Debug writes "Iq"', [(0x5f3edf, b'q')], 'replay'),
        ('writer never cuts a piece', [(0x14cd3bf, b'\xeb')], 'replay'),
    ]


def main():
    image = x.load_image()
    facts = derive(image, write='--write' in sys.argv)
    print(json.dumps(facts, indent=1, sort_keys=True))
    rejected = 0
    for name, patches, check in controls(image):
        try:
            derive(mutated(image, patches), only=SUBSET)
        except (Reject, x.Halt) as err:
            text = str(err) if isinstance(err, Reject) else f'replay: halt {err}'
            require(text.startswith(check), 'control', f'{name} rejected by {text}')
            print(f'control rejected: {name}: {text[:160]}')
            rejected += 1
            continue
        raise Reject(f'control accepted: {name}')
    print(f'VERIFIED: startup IP warnings, {facts["cases"]} cases, {rejected} corruption controls rejected')


if __name__ == '__main__':
    try:
        main()
    except (Reject, x.EvidenceError, x.Halt) as err:
        print(f'FAIL: {err}')
        sys.exit(1)
