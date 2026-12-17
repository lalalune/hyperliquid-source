#!/usr/bin/env python3
"""RE-010 #3920: what text does node #115 give each raw 11 (setSubDeployers) error, and is the word at result +0x28 read?

Offline only. The pinned ELF bytes run in the shared interpreter tools/x86_115.py;
the captured node is never executed.

Each error vector of RE-010-node115-set-sub-deployers-action is run through the
deploy dispatcher 0x2c47660 from its entry (that packet's harness and bodies).
The 0x70 bytes at result +0x10 are then copied into a fresh buffer, as the
exchange consumer 0x2c70fe0 copies [out+0x10, out+0x80) after testing byte +0
for 0xf (0x2c7107b..0x2c710eb). On that copy run, from their own bytes:

- the message wrapper 0x25f77a0 (edx = 0, as at 0x2c710fa), which reaches the
  action-error Display 0x46ef710 through GOT 0x64e28a0 and, through the String
  writer vtable 0x6433078 (+0x18), <String as fmt::Write>::write_str 0x2505f80
  and the template interpreter 0x1680500 (GOT 0x64df6f0) with the formatter
  of its argument;
- the drop 0x2df6730 that 0x2c70fe0 calls on the copy at 0x2c7111f.

The record is the wrapper's String, the bytes of the copy each step reads
(offsets from the copy, which is result +0x10) and the frees the drop makes.
Controls: the 0x158 records are run again with three other words at copy
+0x18 (result +0x28); the text must not change and no step may read it.
Two patches must change texts: the 0x158 Display arm's length (mov edx,
0x14 at 0x46f1f3f) and the Display table entry for 0x158.

    python3 research/work-items/RE-010-node115-set-sub-deployers-status-text/verify.py [--write]
"""
import argparse
import hashlib
import importlib.util
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
ACTION = ROOT / 'research' / 'work-items' / 'RE-010-node115-set-sub-deployers-action' / 'verify.py'
_spec = importlib.util.spec_from_file_location('set_sub_deployers_action', ACTION)
act = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(act)
x = act.x

ORACLE = HERE / 'messages.tsv'
WRAPPER, DISPLAY, DROP = 0x25f77a0, 0x46ef710, 0x2df6730
WRITE_STR, INTERP = 0x2505f80, 0x1680500
WRAPPER_TABLE, DISPLAY_TABLE = 0x5f0510, 0x7d8c1c

BODIES = {
    WRAPPER: (0x25f79ea, 'action error -> message String (table 0x5f0510)'),
    DISPLAY: (0x46f312f, 'action-error Display (table 0x7d8c1c, 418 tags)'),
    WRITE_STR: (0x2505fec, '<String as fmt::Write>::write_str (vtable 0x6433078 +0x18)'),
    0x231e050: (0x231e0de, 'String reserve (from 0x2505fde)'),
    0x231dc90: (0x231dd79, 'String grow (from 0x231e0af)'),
    INTERP: (0x16806c0, 'template interpreter (GOT 0x64df6f0)'),
    0x44dbf70: (0x44dbf87, 'tag 240 argument formatter, on copy +8 (called at 0x1680666)'),
    0x167fa70: (0x167fe99, 'str formatter (GOT 0x64df720, from 0x44dbf81)'),
    DROP: (0x2df6918, 'action-error drop (0x2c70fe0 calls it at 0x2c7111f)'),
}
GOT = {0x64e28a0: DISPLAY, 0x6433090: WRITE_STR, 0x64df6f0: INTERP, 0x64df720: 0x167fa70}

# Consumer 0x2c70fe0 and the direct-call path from it to the dispatcher. Each
# entry: (VA, expected capstone text). Calls are checked by target.
CONSUMER = [
    (0x2c71076, 'call 0x2c69220'),
    (0x2c7107b, 'cmp byte ptr [rsp + 0xe0], 0xf'),
    (0x2c710b9, 'movaps xmm0, xmmword ptr [rsp + 0xf0]'),
    (0x2c710eb, 'movaps xmmword ptr [rsp + 0x50], xmm0'),
    (0x2c710f5, 'lea rsi, [rsp + 0x50]'),
    (0x2c710fa, 'xor edx, edx'),
    (0x2c710fc, 'call 0x25f77a0'),
    (0x2c7111a, 'lea rdi, [rsp + 0x50]'),
    (0x2c7111f, 'call 0x2df6730'),
]
PATH = [
    (0x2c6923a, 'mov rbx, rdi'), (0x2c69738, 'mov rdi, rbx'), (0x2c69744, 'call 0x2bda7c0'),
    (0x2c696bc, 'mov rax, rbx'),
    (0x2bda7da, 'mov rbx, rdi'), (0x2bdb128, 'mov rdi, rsp'), (0x2bdb134, 'call 0x2c1c680'),
    (0x2bdb1d8, 'movaps xmm0, xmmword ptr [rsp]'), (0x2bdb1f7, 'movaps xmmword ptr [rbx], xmm0'),
    (0x2c1c69a, 'mov rbx, rdi'), (0x2c1c9d8, 'mov rdi, rbx'), (0x2c1c9e1, 'call 0x29467e0'),
    (0x2c1c9e6, 'jmp 0x2c1cb83'), (0x2c1ca4b, 'mov word ptr [rbx + 0x10], ax'),
    (0x2c1ca4f, 'mov byte ptr [rbx], 0xf'),
    (0x29467fa, 'mov r13, rdi'), (0x294767d, 'call 0x2c47660'), (0x2947682, 'mov rax, r13'),
]
# Drop range checks that send 0x158 to the bare return 0x2df68cf.
DROP_ANCHORS = [
    (0x2df6737, 'cmp eax, 0xef'), (0x2df676c, 'cmp eax, 0x15f'), (0x2df6773, 'add eax, 0xffffff10'),
    (0x2df6778, 'cmp eax, 0x19'), (0x2df677b, 'ja 0x2df68cf'), (0x2df68d6, 'ret'),
]
# The four static Display arms and their texts (RE action-wire-error-display-115 rows).
STATIC = {0x158: 'Invalid input length', 0x156: 'Invalid perp DEX', 0xf3: 'Invalid perp deployer',
          0x178: 'Perp DEX disabled'}
WORDS = [0, 0xffffffffffffffff, 0x4142434445464748]


def controls(image):
    """(code patches {VA: byte}, data overrides {VA: dword}, what changes). The
    interpreter applies patches to instruction fetches only, so the table entry
    is overridden as data: Display table entry 0x158 then selects the arm of
    tag 0x157 ("Invalid bytes", 0x46f1fba)."""
    rel = (entry(image, DISPLAY_TABLE, 0x157) - DISPLAY_TABLE) & 0xffffffff
    return [
        ({0x46f1f40: 0x13}, {}, '0x158 Display arm length 0x14 -> 0x13 (mov edx at 0x46f1f3f)'),
        ({}, {DISPLAY_TABLE + 4 * 0x158: rel}, 'Display table 0x7d8c1c entry 0x158 -> the 0x157 arm 0x46f1fba'),
    ]


def capstone_text(image, va):
    import capstone
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.syntax = capstone.CS_OPT_SYNTAX_INTEL
    raw = bytes(image.blob[image.offset(va):image.offset(va) + 16])
    insn = next(md.disasm(raw, va))
    return ('%s %s' % (insn.mnemonic, insn.op_str)).strip()


def entry(image, table, k):
    return table + struct.unpack_from('<i', image.blob, image.offset(table) + 4 * k)[0]


def check_static(image, failures):
    relative = image.relative()
    for start, (end, role) in sorted(BODIES.items()):
        s, e = image.exact_fde(start)
        if e != end:
            failures.append('%s FDE end %#x != %#x' % (role, e, end))
        body = bytes(image.blob[image.offset(s):image.offset(s) + (e - s)])
        print('%-62s %#x..%#x %5d B sha256 %s' % (role, s, e, e - s, hashlib.sha256(body).hexdigest()))
    for slot, target in sorted(GOT.items()):
        got = relative.get(slot)
        print('slot %#x relocates to %s' % (slot, '-' if got is None else '%#x' % got))
        if got != target:
            failures.append('slot %#x does not relocate to %#x' % (slot, target))
    for title, rows in (('consumer 0x2c70fe0', CONSUMER), ('call path to the dispatcher', PATH),
                        ('drop 0x2df6730', DROP_ANCHORS)):
        print(title + ':')
        for va, want in rows:
            got = capstone_text(image, va)
            print('  %#x  %s' % (va, got))
            if got != want:
                failures.append('%#x: %r != %r' % (va, got, want))
    for status in sorted(set(STATIC) | {0xf0}):
        arm_w, arm_d = entry(image, WRAPPER_TABLE, status), entry(image, DISPLAY_TABLE, status)
        print('status %#x (tag %d): wrapper arm %#x, Display arm %#x' % (status, status, arm_w, arm_d))
    text = bytes(image.blob[image.offset(0x7ddd64):image.offset(0x7ddd64) + 0x14])
    print('Display arm 0x46f1f2d text 0x7ddd64 (0x14 bytes): %r' % text.decode())
    if text != b'Invalid input length':
        failures.append('0x7ddd64 text %r' % text)


class Run:
    """The dispatcher harness of the action packet, plus the consumer steps."""

    def __init__(self, image, patches=None, data=None):
        self.h = act.Harness(image, patches)
        self.data = dict(data or {})
        m = self.h.m
        m.real = frozenset(set(m.real) | set(BODIES))
        for slot, target in GOT.items():
            m.memory.statics[slot] = target
        m.memory.statics.update(self.data)
        self.result = None
        inner = m.run

        def run(entry_va, args, stack=()):
            value = inner(entry_va, args, stack)
            if entry_va == act.DISPATCH:
                self.result = m.memory.bytes_at(args[x.RDI], 0x80)
            return value
        m.run = run
        self.reads = None
        memory = m.memory
        plain = memory.bytes_at

        def bytes_at(addr, count):
            if self.reads is not None:
                lo, hi = self.window
                for a in range(max(addr, lo), min(addr + count, hi)):
                    self.reads.add(a - lo)
            return plain(addr, count)
        memory.bytes_at = bytes_at

    def consume(self, word=None):
        h, m = self.h, self.h.m
        err = h.zeroed(0x70)
        m.memory.put_bytes(err, self.result[0x10:0x80])
        if word is not None:
            h.put(err + 0x18, word)
        out = h.zeroed(0x18)
        self.window = (err, err + 0x70)
        self.reads = set()
        m.run(WRAPPER, {x.RDI: out, x.RSI: err, x.RDX: 0})
        wrapper_reads = sorted(self.reads)
        cap, ptr, length = (h.get(out + 8 * j) for j in range(3))
        text = m.memory.bytes_at(ptr, length).decode() if length else ''
        self.reads = set()
        before = len(h.events)
        m.run(DROP, {x.RDI: err})
        drop_reads = sorted(self.reads)
        frees = [e.split(':', 1)[1] for e in h.events[before:] if e.startswith('free:')]
        self.reads = None
        return text, wrapper_reads, drop_reads, frees


def spans(offsets):
    out, start, prev = [], None, None
    for o in offsets:
        if start is None:
            start = prev = o
        elif o == prev + 1:
            prev = o
        else:
            out.append((start, prev))
            start = prev = o
    if start is not None:
        out.append((start, prev))
    return ','.join('+%#x' % a if a == b else '+%#x..+%#x' % (a, b) for a, b in out) or 'none'


def derive(image, patches=None, safe=False, data=None):
    run = Run(image, patches, data)
    rows = []
    for name, vrows, caller, dex, items in act.VECTORS:
        items = items[1] if isinstance(items, tuple) else items
        try:
            result, _ = run.h.run(vrows, caller, dex, items)
            if result == '0xe':
                continue
            status = struct.unpack_from('<H', run.result, 0x10)[0]
            word = struct.unpack_from('<Q', run.result, 0x28)[0]
            text, wr, dr, frees = run.consume()
            row = [name, '%#x' % status, '%d' % word, text, spans(wr), spans(dr),
                   ';'.join(frees) if frees else '-']
            if status == 0x158:
                same = []
                for w in WORDS:
                    run.h.run(vrows, caller, dex, items)
                    t2, wr2, dr2, _ = run.consume(w)
                    same.append(t2 == text and 0x18 not in wr2 and 0x18 not in dr2)
                row.append('%d/%d' % (sum(same), len(same)))
            else:
                row.append('-')
        except x.Halt as err:
            if not safe:
                raise
            row = [name, 'halt: %s' % err, '-', '-', '-', '-', '-', '-']
        rows.append(row)
    return rows, run


def render(rows):
    head = ('# vector\tstatus (+0x10)\tword +0x28\ttext of 0x25f77a0\tcopy bytes read by 0x25f77a0'
            '\tcopy bytes read by 0x2df6730\tfree sizes\tword controls (same text, word unread)')
    return '\n'.join([head] + ['\t'.join(r) for r in rows]) + '\n'


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument('--target', default=str(x.BINARY))
    ap.add_argument('--write', action='store_true', help='rewrite messages.tsv')
    args = ap.parse_args()
    try:
        image = x.load_image(args.target)
    except x.EvidenceError as err:
        sys.exit('refusing input: %s' % err)
    failures = []
    check_static(image, failures)
    rows, run = derive(image)
    for r in rows:
        print('%-24s %-6s %-4s %-58s wrapper %-14s drop %-10s free %-4s words %s' % tuple(r))
        status, text = int(r[1], 16), r[3]
        if status in STATIC and text != STATIC[status]:
            failures.append('%s: text %r' % (r[0], text))
        if status == 0x158 and (r[7] != '%d/%d' % (len(WORDS), len(WORDS)) or r[4] != '+0x0..+0x1'
                                or r[5] != '+0x0..+0x1'):
            failures.append('%s: the 0x158 path reads more than the tag or depends on the word' % r[0])
    covered = {}
    for va in run.h.m.seen:
        start = image.fde(va)[0]
        covered[start] = covered.get(start, 0) + 1
    print('steps %d; consumer-side bodies executed: %s' % (run.h.m.steps, ', '.join(
        '%#x:%d' % (s, covered[s]) for s in sorted(covered) if s in BODIES or s == INTERP
        or s not in act.BODIES)))
    for start in BODIES:
        if start not in covered:
            failures.append('body %#x never runs' % start)
    for patches, data, what in controls(image):
        other, _ = derive(image, patches, safe=True, data=data)
        changed = [(a, b) for a, b in zip(rows, other) if a[:4] != b[:4]]
        print('control %-62s %d/%d records change' % (what, len(changed), len(rows)))
        for a, b in changed[:3]:
            print('    %-24s %r -> %r' % (a[0], a[3], b[3]))
        if not changed:
            failures.append('control %s not detected' % what)
    text = render(rows)
    if args.write:
        ORACLE.write_text(text)
    elif not ORACLE.exists() or ORACLE.read_text() != text:
        failures.append('messages.tsv differs from the re-derived records')
    print('messages.tsv sha256 %s' % hashlib.sha256(text.encode()).hexdigest())
    if failures:
        print('\n'.join('FAIL ' + f for f in failures))
        sys.exit(1)
    print('OK: messages.tsv re-derived from #115 bytes')


if __name__ == '__main__':
    main()
