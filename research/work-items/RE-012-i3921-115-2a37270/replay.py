"""Static replay for the interest response. No target or object execution."""
import hashlib
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

import capstone
import elftools
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = Path(sys.argv[1]) if len(sys.argv) == 2 else HERE.parents[2]
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START = 0x2a37270
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True


def require(ok, label):
    if not ok:
        raise ValueError(label)


def rust():
    compiler = ['rustup', 'run', '1.95.0', 'rustc']
    print(subprocess.check_output(compiler + ['-V'], text=True).strip(),
          'capstone', capstone.__version__, 'pyelftools', elftools.__version__)
    with tempfile.TemporaryDirectory() as tmp:
        obj = Path(tmp) / 'layout.o'
        subprocess.run(compiler + ['--edition=2024', '--target', 'x86_64-unknown-linux-gnu',
                       '-O', '--crate-type', 'lib', '--emit=obj', str(HERE / 'layout.rs'),
                       '-o', str(obj)], check=True)
        with obj.open('rb') as f:
            elf = ELFFile(f)
            layout = struct.unpack('<7Q', elf.get_section_by_name('.rodata.LAYOUT').data())
            print('row reply under reply_offset overlap_offset timed value_offset', layout)
            tags = []
            for name in ('absent', 'empty_tree'):
                code = elf.get_section_by_name('.text.' + name).data()
                ins = list(md.disasm(code, 0))
                require([i.mnemonic for i in ins[:3]] == ['mov', 'movabs', 'mov']
                        and ins[1].op_str.startswith('rcx, ')
                        and ins[2].op_str == 'qword ptr [rdi], rcx', name)
                tags.append(ins[1].operands[1].imm % (1 << 64))
                print(name, hex(tags[-1]), hashlib.sha256(code).hexdigest())
            return layout, tags


def read(va, size):
    offsets = list(node.address_offsets(va, size))
    require(len(offsets) == 1, hex(va))
    node.stream.seek(offsets[0])
    return node.stream.read(size)


def body(va, length):
    fde = base + index[va - base]
    pc, size = struct.unpack('<iI', read(fde + 8, 8))
    require((fde + 8 + pc, size) == (va, length), 'FDE')
    raw = read(va, size)
    ops = list(md.disasm(raw, va))
    require(sum(i.size for i in ops) == size, 'decode')
    print(hex(va), 'FDE', hex(fde), size, len(ops), hashlib.sha256(raw).hexdigest())
    return fde, ops


def table(fde):
    size, delta = struct.unpack('<Bi', read(fde + 16, 5))
    va = fde + 17 + delta
    require(size == 4 and va == 0x251c48, 'LSDA pointer')
    data = read(va, 100)
    require(tuple(data[:5]) == (255, 155, 101, 1, 95), 'LSDA format')
    pos = 5

    def unsigned():
        nonlocal pos
        value = 0
        for shift in range(0, 35, 7):
            byte = data[pos]
            pos += 1
            value |= (byte & 127) << shift
            if byte < 128:
                return value
        raise ValueError('uleb')

    rows = []
    while pos < len(data):
        a, n, pad, action = [unsigned() for _ in range(4)]
        rows.append((START + a, START + a + n, START + pad if pad else 0, action))
    require(len(rows) == 16, 'call sites')
    print('LSDA', hex(va), len(rows), 'rows')
    return rows


def expect(addr, *texts):
    for text in texts:
        i = code[addr]
        require(i.mnemonic + ' ' + i.op_str == text, (hex(addr), text, i.op_str))
        addr += i.size


def cleanup(ops, offset, absent):
    # Compare the complete wrapper, including both resolved tail destinations.
    a = ops[0].address
    field = "8" if offset == 0 else hex(offset + 8)
    ptr = '[rdi]' if not offset else f'[rdi + {offset:#x}]'
    expect(a, f'mov rax, qword ptr {ptr}', 'mov rcx, rax', 'neg rcx',
           f'jo {ops[15].address:#x}', f'movabs rcx, {absent:#x}', 'cmp rax, rcx',
           f'je {ops[14].address:#x}', 'test rax, rax', f'je {ops[14].address:#x}',
           f'mov rdi, qword ptr [rdi + {field}]', 'shl rax, 3',
           'lea rsi, [rax + rax*4]', 'xor edx, edx')
    j = ops[13]
    require(j.mnemonic == 'jmp' and j.address + j.size + j.disp == 0x64df4a0, 'slot')
    require(ops[14].mnemonic == 'ret', 'return')
    expect(ops[15].address, f'add rdi, {field}', 'jmp 0x246f720')


def owners(rows, timed_offset):
    found = {}
    for lo, hi, pad, action in rows:
        if action or pad not in pads:
            continue
        base_slot, helper, continuation = pads[pad]
        expect(pad, 'mov rbx, rax', f'lea rdi, [rsp + {base_slot:#x}]',
               f'call {helper:#x}', f'jmp {continuation:#x}')
        slot = base_slot + (timed_offset if helper == 0x29eb680 else 0)
        for i in reader:
            if i.mnemonic == 'call' and lo <= i.address and i.address + i.size <= hi:
                require(i.address not in found, 'overlap')
                found[i.address] = (pad, slot)
    require(found == expected, 'reply ownership')
    return found


def reject(label, fn):
    try:
        fn()
    except ValueError:
        print('rejected', label)
        return
    raise ValueError('accepted ' + label)


pads = {
    0x2a37d33: (0x70, 0x29e5d70, 0x2a37d85),
    0x2a37d42: (0x30, 0x29e8660, 0x2a37da0),
    0x2a37d06: (0x70, 0x29eb680, 0x2a37da0),
    0x2a37d1e: (0x30, 0x29e5d70, 0x2a37da0),
}
expected = {
    0x2a37553: (0x2a37d33, 0x70), 0x2a37599: (0x2a37d33, 0x70),
    0x2a37663: (0x2a37d42, 0x30), 0x2a376a1: (0x2a37d42, 0x30),
    0x2a3775c: (0x2a37d06, 0x80), 0x2a377ca: (0x2a37d1e, 0x30),
    0x2a37cc0: (0x2a37d1e, 0x30), 0x2a37cfb: (0x2a37d1e, 0x30),
}

layout, (absent, tree) = rust()
require(layout == (40, 32, 48, 0, 32, 64, 16) and tree + 1 == absent, 'layout')
with (ROOT / 'artifacts/node/115/hl-node').open('rb') as f:
    digest = hashlib.sha256()
    for chunk in iter(lambda: f.read(1 << 20), b''):
        digest.update(chunk)
    require(digest.hexdigest() == SHA, 'digest')
    print('node115', SHA)
    node = ELFFile(f)
    hdr = node.get_section_by_name('.eh_frame_hdr')
    base = hdr['sh_addr']
    require(tuple(hdr.data()[:4]) == (1, 27, 3, 59), 'index encoding')
    index = dict(struct.iter_unpack('<ii', hdr.data()[12:]))
    fde, reader = body(START, 2891)
    rows = table(fde)
    code = {i.address: i for i in reader}
    for helper, off in [(0x29e5d70, 0), (0x29e8660, 0), (0x29eb680, layout[-1])]:
        _, ops = body(helper, 61 + bool(off))
        code.update((i.address, i) for i in ops)
        cleanup(ops, off, absent)
    for a in (0x2a373c2, 0x2a37509):
        expect(a, f'movabs rax, {tree:#x}', 'inc rax', 'mov qword ptr [rsp + 8], rax')
    expect(0x2a373e4, 'mov qword ptr [rsp + 0x30], rax', 'mov qword ptr [rsp + 0x38], rcx',
           'movapd xmmword ptr [rsp + 0x40], xmm0', 'mov qword ptr [rsp + 0x50], 0')
    expect(0x2a3752b, 'movapd xmmword ptr [rsp + 0x80], xmm0',
           'mov qword ptr [rsp + 0x70], rax', 'mov qword ptr [rsp + 0x78], rcx')
    expect(0x2a3761a, 'movupd xmm1, xmmword ptr [rsp + 8]',
           'movupd xmm2, xmmword ptr [rsp + 0x18]', 'movapd xmmword ptr [rsp + 0x40], xmm2',
           'movapd xmmword ptr [rsp + 0x30], xmm1', 'mov qword ptr [rsp + 0x50], rax',
           'movsd qword ptr [rsp + 0x58], xmm0')
    expect(0x2a37700, 'movaps xmm0, xmmword ptr [rsp + 0x30]',
           'movapd xmm1, xmmword ptr [rsp + 0x40]', 'movapd xmm2, xmmword ptr [rsp + 0x50]',
           'movups xmmword ptr [rsp + 0x80], xmm0', 'movupd xmmword ptr [rsp + 0x90], xmm1',
           'movupd xmmword ptr [rsp + 0xa0], xmm2')
    expect(0x2a37762, 'lea rax, [rsp + 0x80]', 'movupd xmm0, xmmword ptr [rax]',
           'movupd xmm1, xmmword ptr [rax + 0x10]', 'movapd xmmword ptr [rsp + 0x40], xmm1',
           'movapd xmmword ptr [rsp + 0x30], xmm0')
    expect(0x2a37825, 'movaps xmm0, xmmword ptr [rsp + 0x30]',
           'movaps xmm1, xmmword ptr [rsp + 0x40]', 'mov rax, qword ptr [rsp + 0x108]',
           'movups xmmword ptr [rax + 0x10], xmm1', 'movups xmmword ptr [rax], xmm0')
    expect(0x2a37d85, 'mov rax, 0xfffffffffffffff0', 'mov rcx, qword ptr [rsp + 0x68]',
           'lock xadd qword ptr [rcx], rax')
    for addr, (pad, slot) in sorted(owners(rows, layout[-1]).items()):
        print(hex(addr), 'pad', hex(pad), 'drop', hex(pads[pad][1]), 'reply rsp+', hex(slot))
    reject('timed offset zero', lambda: owners(rows, 0))
    reject('swapped niche', lambda: cleanup(ops, layout[-1], tree))
    altered = [(a, b, 0x2a37d42 if p == 0x2a37d33 else p, t) for a, b, p, t in rows]
    reject('wrong landing pad', lambda: owners(altered, layout[-1]))
