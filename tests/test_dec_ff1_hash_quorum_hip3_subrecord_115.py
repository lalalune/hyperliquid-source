#!/usr/bin/env python3
"""DEC r/m (FF /1) in the hash-quorum and Hip3-subrecord interpreters (#115).

Both tools modelled INC r/m (FF /0) but refused its decrement sibling
FF /1 with ``unsupported ff form``, so a node #115 body using e.g.
``ff c8`` (DEC EAX) could not be interpreted.  The same byte sequences
run on both machines here.
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))

import hash_quorum_state_wire_115 as quorum  # noqa: E402
import hip3_subrecord_helpers_115 as subrecord  # noqa: E402

ENTRY = 0x1000
SCRATCH = 0x2000_0000
MASK = (1 << 64) - 1


class StubImage:
    """Minimal image: code bytes at ENTRY, no relocations."""

    def __init__(self, code):
        self.code = bytes(code) + b'\xc3' + b'\xcc' * 16
        self.cache = {}
        self.reloc = {}

    def read(self, va, n):
        off = va - ENTRY
        if off < 0 or off + n > len(self.code):
            raise ValueError('read outside stub code at 0x%x' % va)
        return self.code[off:off + n]


def run(mod, code, regs=None, cf=False, mem=None):
    machine = mod.Machine(StubImage(code), {})
    for reg, value in (regs or {}).items():
        machine.regs[reg] = value
    machine.cf = cf
    for addr, value, size in mem or []:
        machine.store(addr, value, size)
    machine.run(ENTRY)
    return machine


def check(mod):
    name = mod.__name__

    # DEC EAX (ff c8): 1 -> 0 sets ZF, preserves CF, zero-extends.
    m = run(mod, b'\xff\xc8', {0: 0xdead_0000_0000_0001}, cf=True)
    assert m.regs[0] == 0 and m.zf and m.cf, name

    # DEC RAX (48 ff c8): 0 wraps to 2**64-1, ZF clear, CF preserved.
    m = run(mod, b'\x48\xff\xc8', {0: 0}, cf=True)
    assert m.regs[0] == MASK and not m.zf and m.cf, name

    # DEC AX (66 ff c8): 16-bit operand, upper bits preserved.
    m = run(mod, b'\x66\xff\xc8', {0: 0x1234_0000})
    assert m.regs[0] == 0x1234_ffff and not m.zf, name

    # DEC R8D (41 ff c8) and DEC R8 (49 ff c8): REX.B selects r8.
    m = run(mod, b'\x41\xff\xc8', {8: 0xdead_0000_0000_0005})
    assert m.regs[8] == 4, name
    m = run(mod, b'\x49\xff\xc8', {8: 5})
    assert m.regs[8] == 4, name

    # DEC dword [RAX] (ff 08): memory operand decrements in place.
    m = run(mod, b'\xff\x08', {0: SCRATCH}, mem=[(SCRATCH, 1, 4)])
    assert m.load(SCRATCH, 4) == 0 and m.zf, name

    # OF is defined on the signed boundary in both tools (and only
    # there): DEC 0x80000000 -> 0x7fffffff and INC 0x7fffffff ->
    # 0x80000000 set OF; DEC 1 -> 0 does not.
    m = run(mod, b'\xff\xc8', {0: 0x8000_0000})
    assert m.regs[0] == 0x7fff_ffff and m.of, name
    m = run(mod, b'\xff\xc0', {0: 0x7fff_ffff})
    assert m.regs[0] == 0x8000_0000 and m.of, name
    m = run(mod, b'\xff\xc8', {0: 1})
    assert m.regs[0] == 0 and not m.of, name
    # Same OF boundary at 16/64-bit widths, and a following
    # non-boundary inc/dec clears a previously set OF (no stale OF).
    m = run(mod, b'\x66\xff\xc8', {0: 0x8000})
    assert m.regs[0] == 0x7fff and m.of, name
    m = run(mod, b'\x48\xff\xc0', {0: 0x7fff_ffff_ffff_ffff})
    assert m.regs[0] == 0x8000_0000_0000_0000 and m.of, name
    m = run(mod, b'\xff\xc8\xff\xc8', {0: 0x8000_0000})
    assert m.regs[0] == 0x7fff_fffe and not m.of, name

    # Decode shape: op/size/length for the plain and REX.W forms.
    ins = mod.decode(StubImage(b'\xff\xc8'), ENTRY)
    assert (ins.op, ins.size, ins.length) == ('dec', 4, 2), name
    ins = mod.decode(StubImage(b'\x48\xff\xc8'), ENTRY)
    assert (ins.op, ins.size, ins.length) == ('dec', 8, 3), name
    ins = mod.decode(StubImage(b'\x66\xff\xc8'), ENTRY)
    assert (ins.op, ins.size, ins.length) == ('dec', 2, 3), name

    # Undefined FF /7 (ff f8) stays refused.
    try:
        mod.decode(StubImage(b'\xff\xf8'), ENTRY)
    except mod.Reject:
        pass
    else:
        raise AssertionError('%s accepted FF /7' % name)


def main():
    for mod in (quorum, subrecord):
        check(mod)
    print('DEC FF /1 ok on hash-quorum + hip3-subrecord interpreters')


if __name__ == '__main__':
    main()
