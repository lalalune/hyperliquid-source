"""RE-010 #3912. Check four sets of three calls on Exchange in node 115."""
import hashlib
from pathlib import Path
import sys

import capstone

HERE = Path(__file__).resolve().parent

MANIFEST_EXTERNAL = frozenset()


def manifest_entries(text, external=frozenset()):
    """Parse MANIFEST.sha256 lines into {name: digest}, refusing a
    duplicate name, a malformed line, or a name escaping the packet
    other than an explicitly pinned external entry."""
    entries = {}
    for line in text.splitlines():
        if not line.strip() or line.strip().startswith('#'):
            continue
        digest, sep, name = line.partition('  ')
        if not sep or len(digest) != 64 or not name:
            raise ValueError(f'malformed MANIFEST line: {line!r}')
        if (name.startswith('/') or '..' in name.split('/')) and name not in external:
            raise ValueError(f'MANIFEST name escapes the packet: {name!r}')
        if name in entries:
            raise ValueError(f'duplicate MANIFEST entry: {name!r}')
        entries[name] = digest
    return entries


def check_manifest():
    from hashlib import sha256
    entries = manifest_entries((HERE / 'MANIFEST.sha256').read_text(),
                               MANIFEST_EXTERNAL)
    files = {p.relative_to(HERE).as_posix() for p in HERE.rglob('*')
             if p.is_file() and p.name != 'MANIFEST.sha256'
             and '__pycache__' not in p.parts}
    if set(entries) - MANIFEST_EXTERNAL != files:
        raise ValueError('manifest packet files')
    if set(entries) & MANIFEST_EXTERNAL != MANIFEST_EXTERNAL:
        raise ValueError('manifest external files')
    for name, digest in entries.items():
        if sha256((HERE / name).resolve().read_bytes()).hexdigest() != digest:
            raise ValueError(f'manifest hash {name}')

sys.path.insert(0, str(HERE.parent / 'RE-001-node115-assets-binary-inventory'))
import features
import receiver
import state

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
# Each executor takes the Exchange pointer in rdx. C uses the longer Locus.
ENTRIES = (0x28cd7a0, 0x538cd30, 0x5397b50)
GROUPS = {
    'transfer': (0x2bfd360, 0x54e9610, 0x54e6510),
    'books': (0x2c52d30, 0x55c3680, 0x55c3ea0),
    'contract': (0x2c552f0, 0x55c8120, 0x55c86c0),
    'balance': (0x2c70160, 0x55ffc90, 0x5600b00),
}
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
MD.detail = True


def check(ok, info):
    if not ok:
        raise ValueError(info)


def body(b, a):
    raw = b.image.read('.text', a, b.size[a])
    code = list(MD.disasm(raw, a))
    check(code[-1].address + code[-1].size == b.end[a], hex(a))
    print(f'{a:#x}..{b.end[a]:#x} sha256={hashlib.sha256(raw).hexdigest()}')
    return code


def writer(b, start, shift):
    ins = {i.address: i for i in body(b, start)}
    delta = start - 0x5480950
    for at, field, operation, name in [
        (0x5480dd9, 0x3ad8, 'lea', b'Books'),
        (0x54814b7, 0x4268, 'mov', b'initial_usdc_evm_system_balance'),
    ]:
        at += delta
        load = ins[at]
        check(load.mnemonic == operation and load.op_str ==
              'r8, ' + ('qword ptr ' if operation == 'mov' else '') + f'[r15 + {field+shift:#x}]', hex(at))
        key = ins[at + 7]
        check(key.mnemonic == 'lea' and key.op_str.startswith('rdx, [rip '), hex(at))
        target = key.address + key.size + key.operands[1].mem.disp
        check(b.image.read('.rodata', target, len(name)) == name, hex(target))
        count = ins[at + 17]
        check(count.mnemonic == 'mov' and count.op_str.startswith('ecx, ') and
              count.operands[1].imm == len(name) and ins[at + 25].mnemonic == 'call', hex(at))
        print(f'  {at:#x} {operation} {load.op_str} with {target:#x} {name.decode()}')


def matches(fields, kind, shift):
    if kind == 'books':
        return {0x3ae0 + shift, 0x3ae8 + shift} <= fields
    return 0x4268 + shift in fields


def main():
    check_manifest()
    check(hashlib.sha256(features.scan.TARGET.read_bytes()).hexdigest() == SHA, 'node')
    print(SHA, 'capstone', capstone.__version__)
    b = features.Binary()
    known = state.proved(b)
    print(len(known), 'checked state arguments')
    writer(b, 0x5480950, 0)
    writer(b, 0x5481900, 0xb70)
    for kind, targets in GROUPS.items():
        for entry, target in zip(ENTRIES, targets, strict=True):
            shift = 0xb70 if entry == ENTRIES[-1] else 0
            code = body(b, target)
            check(state.decided()[target] == ('Exchange', 'rsi'), kind)
            check(not b.slots[target] and not b.taken[target], 'address taken')
            check(b.callers[target] & set(ENTRIES) == {entry}, 'executor set')
            sites = [entry + off for off, op, to in b.row[entry].calls if op == 'call' and to == target]
            check(sites and ('rdx', 0, 'rsi') in state.handed(b, entry, target), 'argument')
            fields = state.used(b, target, 'rsi')
            check(matches(fields, kind, shift), 'required fields absent')
            check(not matches(fields, kind, shift ^ 0xb70), 'layout swap not detected')
            print(f'  {entry:#x} rdx -> rsi at', *map(hex, sites), 'direct callers', len(b.callers[target]))
            print('  receiver offsets >= 0x700', *map(hex, sorted(v for v in fields if v >= 0x700)))
            for i in code:
                for op in i.operands:
                    if op.type != capstone.x86.X86_OP_MEM or i.mnemonic == 'lea':
                        continue
                    if op.mem.disp - shift in ((0x3ae0, 0x3ae8) if kind == 'books' else (0x4268,)):
                        print(f'  {i.address:#x} {i.mnemonic} {i.op_str}')
    print('12 receiver checks, 12 layout substitutions refused')
    for a in (0x2c25160, 0x555ad20, 0x555bee0, 0x2c47660, 0x55aca20, 0x55b2720):
        reg = 'rdi' if a in (0x2c25160, 0x555ad20, 0x555bee0) else 'rsi'
        fields = state.used(b, a, reg)
        check(not any(matches(fields, k, shift) for k in GROUPS for shift in (0, 0xb70)), hex(a))
        print(f'{a:#x} {reg} no such direct field, left open')


if __name__ == '__main__':
    main()
