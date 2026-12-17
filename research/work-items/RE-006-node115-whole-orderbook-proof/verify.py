"""Offline #115 cancel-by-client-id path and independent Rust object comparison."""
import csv
import sys
import hashlib
import json
import struct
import subprocess
import tempfile
from pathlib import Path

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
MAPPER = 0x5b31050
ERROR, MALLOC, FREE = 0x141e264, 0x6355830, 0x635de30
PATHS = [(0x5133120, 0x556f2c0, 0x5b31ea0, 0x5864a40, 0x55f77c0, 0x16c0),
         (0x5132f80, 0x556f420, 0x5b320d0, 0x5866670, 0x55f8530, 0xb50)]
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
unpack = struct.unpack_from


def check(ok, why):
    if not ok:
        raise ValueError(why)


def digest(b):
    return hashlib.sha256(b).hexdigest()


def build():
    rust = ['rustc', '+1.95.0']
    print(subprocess.check_output(rust + ['-V'], text=True).strip(),
          'capstone', cs.__version__, 'pyelftools', elftools.__version__)
    objects = []
    with tempfile.TemporaryDirectory(dir=ROOT / 'work') as tmp:
        subprocess.run(rust + ['--edition=2021', '-O', '-Clto=thin', '-Ccodegen-units=16',
                               '--emit=obj', str(HERE / 'convert.rs')], cwd=tmp, check=True)
        for p in Path(tmp).glob('*.o'):
            with p.open('rb') as stream:
                obj = ELFFile(stream)
                for sec in obj.iter_sections():
                    if sec.name.startswith('.rela.text.') and 'SpecFromIterNested' in sec.name:
                        body = obj.get_section(sec['sh_info'])
                        syms = obj.get_section(sec['sh_link'])
                        rel = [(r['r_offset'], r['r_info_type'], r['r_addend'],
                                syms.get_symbol(r['r_info_sym']).name)
                               for r in sec.iter_relocations()]
                        objects.append((body.data(), rel))
    check(len(objects) == 1, 'expected one nested collection section')
    return objects[0]


def section(name):
    return elf.get_section_by_name(name)


def data(name, va, n):
    sec = section(name)
    off = va - sec['sh_addr']
    check(0 <= off <= sec['sh_size'] - n, name)
    k = sec['sh_offset'] + off
    return image[k:k+n]


def unwind_index():
    hdr = section('.eh_frame_hdr')
    base = hdr['sh_addr']
    raw = hdr.data()
    check(raw[:4] == bytes.fromhex('011b033b'), 'header encodings')
    count, = unpack('<I', raw, 8)
    return {base + pc: base + fde for pc, fde in
            struct.iter_unpack('<ii', raw[12:12 + count*8])}


def fde(x):
    addr = index[x]
    length, back, start, size, aug = unpack('<IIiIB', data('.eh_frame', addr, 17))
    check(addr + 8 + start == x and length >= 13 + aug, 'FDE PC')
    cie = data('.eh_frame', addr + 4 - back, 26)
    check(cie[4:9] == b'\0\0\0\0\1', 'CIE version')
    if aug == 4:
        check(cie[9:14] == b'zPLR\0' and cie[23:25] == b'\x1b\x1b', 'LSDA encoding')
        lsda = addr + 17 + unpack('<i', data('.eh_frame', addr + 17, 4))[0]
    else:
        check(aug == 0 and cie[9:12] == b'zR\0' and cie[16] == 27, 'PC encoding')
        lsda = None
    return size, lsda


def pads(addr):
    if addr is None:
        return []
    raw = data('.gcc_except_table', addr, 40)
    check(raw[0] == 255 and raw[1] in (255, 155), 'LSDA header')
    pos = 2 if raw[1] == 255 else 3
    check(raw[pos] == 1, 'call site format')
    pos += 1

    def uleb():
        nonlocal pos
        val = shift = 0
        while True:
            byte = raw[pos]
            pos += 1
            val |= (byte & 127) << shift
            if byte < 128:
                return val
            shift += 7

    end = uleb() + pos
    rows = []
    while pos < end:
        start, length, pad, action = (uleb() for _ in range(4))
        if pad:
            rows.append((start, start + length, pad, action))
    check(pos == end, 'LSDA table')
    return rows


def bindings():
    got = section('.got')
    slots = {}
    for slot, info, val in struct.iter_unpack('<QQq', section('.rela.dyn').data()):
        if got['sh_addr'] <= slot < got['sh_addr'] + got['sh_size'] and info == 8:
            slots[slot] = val
    rel = section('.rela.plt')
    syms = section('.dynsym')
    stubs = []
    for i, r in enumerate(rel.iter_relocations()):
        if syms.get_symbol(r['r_info_sym']).name == '_Unwind_Resume':
            va = section('.plt')['sh_addr'] + 16 * (i + 1)
            stub = data('.plt', va, 6)
            check(r['r_info_type'] == 7 and stub[:2] == b'\xff\x25' and
                  va + 6 + unpack('<i', stub, 2)[0] == r['r_offset'], 'PLT')
            stubs.append(va)
    resume, = stubs
    return slots, resume


def compare(raw, rel):
    names = {'_rjem_malloc': MALLOC, '_rjem_sdallocx': FREE,
             '_RNvNtCslNYArtu3iFV_5alloc7raw_vec12handle_error': ERROR}
    placed = bytearray(raw)
    check([r[0] for r in rel] == [102, 125, 224, 328, 336], 'object relocation set')
    for off, kind, add, name in rel:
        if name == '_Unwind_Resume':
            check(kind == 4, 'PLT32')
            dest = resume
        else:
            check(kind == 9, 'GOTPCREL')
            dest, = [s for s, v in slots.items() if v == names[name]]
        check(add == -4, 'addend')
        struct.pack_into('<i', placed, off, dest + add - (MAPPER + off))
        print(f'+{off:#x} type={kind} {name} -> {dest:#x}')
    target = data('.text', MAPPER, fde(MAPPER)[0])
    diff = [i for i, (a, b) in enumerate(zip(raw, target)) if a != b]
    print('object', digest(raw), 'raw differing offsets', diff)
    print('placed', digest(placed), 'target', digest(target))
    check(placed == target, 'placed byte mismatch')
    print('unmasked match', len(target), 'bytes')


def decode(x, body):
    ins = {i.address-x: i for i in md.disasm(body, x)}
    check(sum(i.size for i in ins.values()) == len(body), 'decode extent')
    return ins


def reachable(x, ins, roots):
    seen = set()
    stack = list(roots)
    while stack:
        k = stack.pop()
        if k in seen:
            continue
        check(k in ins, 'invalid CFG destination')
        seen.add(k)
        i = ins[k]
        if i.group(cs.CS_GRP_JUMP):
            check(i.operands[0].type == cs.CS_OP_IMM, 'indirect jump')
            stack.append(i.operands[0].imm - x)
        if i.mnemonic not in ('jmp', 'ud2', 'ret') and k + i.size in ins:
            stack.append(k + i.size)
    return seen


def calls(ins):
    result = {}
    for k, i in ins.items():
        if i.mnemonic != 'call':
            continue
        op = i.operands[0]
        if op.type == cs.CS_OP_IMM:
            result[k] = op.imm
        else:
            check(op.mem.base == cs.x86.X86_REG_RIP, 'non-RIP call')
            result[k] = slots[i.address + i.size + op.mem.disp]
    return result


def inspect(x, size, edges, landing, body=None):
    n, lsda = fde(x)
    check(n == size, 'extent')
    ins = decode(x, data('.text', x, size) if body is None else body)
    check(not any(op.type == cs.CS_OP_MEM and op.mem.base == cs.x86.X86_REG_RIP
                  for i in ins.values() if i.mnemonic != 'call' for op in i.operands),
          'unexpected RIP data dependency')
    check(calls(ins) == edges, 'call destination mismatch')
    rows = pads(lsda)
    bound = {k: p for lo, hi, p, action in rows for k in edges if lo <= k < hi}
    check(bound == landing, 'landing pads')
    normal = reachable(x, ins, [0])
    check({k for k in edges if k in normal} == {
        340: {0x64, 0x7b, 0xde}, 343: set(edges), 281: {0x2a, 0x45, 0xb6},
        531: {0x137, 0x1c5}}[size], 'normal call set')
    reached = reachable(x, ins, [0, *bound.values()])
    check(all(k in reached or i.mnemonic == 'nop' for k, i in ins.items()), 'orphan block')
    print(f'{x:#x}+{size} FDE={index[x]:#x} insns={len(ins)} normal={len(normal)}',
          'calls', ' '.join(f'{k:x}->{v:x}' for k, v in edges.items()), 'LSDA', rows)
    return ins


def expect(ins, k, asm):
    check(ins[k].mnemonic + ' ' + ins[k].op_str == asm, asm)


def registered(x, component):
    w = windows[x]
    n = fde(x)[0]
    check(w['component'] == component and w['end'] == x + n and
          w['target_body_sha256'] == digest(data('.text', x, n)) and
          not w['non_relocation_difference_offsets'], 'catalogue anchor ' + hex(x))


def route(wrapper, gate, collect, loop, cancel, count, corrupt=False):
    registered(wrapper, 'action-dispatch')
    registered(cancel, 'orderbook')
    w = decode(wrapper, data('.text', wrapper, fde(wrapper)[0]))
    check(0xba in reachable(wrapper, w, [0]), 'wrapper CFG')
    expect(w, 0xba, f'call {gate:#x}')
    expect(w, 0xc4, 'cmp eax, 0x1a2')
    print(f'wrapper {wrapper:#x}+ba -> {gate:#x} counter={count:#x}')
    body = bytearray(data('.text', gate, 343))
    if corrupt:
        struct.pack_into('<i', body, 0x138, PATHS[1][2] - (gate + 0x13c))
    g = inspect(gate, 343, {0x36: FREE, 0x7f: MAPPER, 0xbf: 0x421a520,
                            0xcc: 0x421a3c0, 0x137: collect}, {}, body)
    expect(g, 0x1e, 'cmp r13, 0x2711')
    expect(g, 0x25, f'jb {gate+0x49:#x}')
    expect(g, 0x40, 'mov ax, 0x158')
    expect(g, 0x97, f'mov rax, qword ptr [r15 + {count:#x}]')
    expect(g, 0xb5, f'mov qword ptr [r15 + {count:#x}], rcx')
    expect(g, 0xb1, 'cmovae rcx, rax')
    expect(g, 0xac, 'mov byte ptr [rsp + 6], 3')
    expect(g, 0xda, f'mov dword ptr [r15 + {count + 0x3740:#x}], eax')
    expect(g, 0xe5, f'mov qword ptr [r15 + {count + 0x3738:#x}], rax')
    expect(g, 0xf6, 'shl r13, 5')
    expect(g, 0x13c, 'mov ax, 0x1a2')
    c = inspect(collect, 281, {0x2a: ERROR, 0x45: MALLOC, 0xb6: loop, 0xe1: 0x5b0c670,
                               0xe8: 0x1680cab, 0xfd: resume, 0x10b: FREE, 0x114: resume},
                {0x2a: 0xee, 0xb6: 0xdb, 0xe1: 0xe8})
    expect(c, 0x39, 'imul r15, r12, 0x70')
    l = inspect(loop, 531, {0x137: cancel, 0x1c5: FREE, 0x205: FREE, 0x20e: resume},
                {0x137: 0x1dd})
    expect(l, 0xc7, 'add rbx, 0x20')
    expect(l, 0x5a, 'imul rcx, rbp, 0x70')
    expect(l, 0x144, 'cmp eax, 0x1a2')
    end = decode(cancel, data('.text', cancel, fde(cancel)[0]))
    expect(end, 0x4a0, f'mov rax, qword ptr [r15 + {count+8:#x}]')
    expect(end, 0x4b5, f'mov qword ptr [r15 + {count+8:#x}], rcx')


def reject(reason, fn):
    try:
        fn()
    except ValueError as err:
        check(str(err) == reason, str(err))
        print('rejected:', reason)
        return
    raise ValueError('corruption accepted')


def reconcile():
    inventory = HERE.parent / 'RE-006-node115-orderbook-mapped-inventory/inventory.tsv'
    with inventory.open() as f:
        rows = {int(r['start_va'], 16): int(r['end_va'], 16)
                for r in csv.DictReader(f, delimiter='\t')}
    from collections import Counter
    print('inventory exact extent joins', Counter(
        windows[x]['component'] if x in windows and windows[x]['end'] == end
        else 'no exact window' for x, end in rows.items()))
    print('orderbook windows outside inventory',
          sum(x not in rows and w['component'] == 'orderbook' for x, w in windows.items()))
    for x in [MAPPER] + [x for path in PATHS for x in path[1:4]]:
        n = fde(x)[0]
        hits = [w['id'] for w in windows.values() if w['start'] < x+n and w['end'] > x]
        print(hex(x), n, 'mapped', rows.get(x) == x+n, 'overlaps', hits)


if __name__ == '__main__':
    raw, rel = build()
    target = ROOT / 'artifacts/node/115/hl-node'
    image = target.read_bytes()
    check(digest(image) == SHA, 'digest')
    print('node115', SHA)
    with target.open('rb') as stream:
        elf = ELFFile(stream)
        index = unwind_index()
        slots, resume = bindings()
        windows = {w['start']: w for w in json.loads(
            (ROOT / 'research/catalogue/byte-coverage.json').read_bytes())['windows']}
        if sys.argv[1:] == ['--scope']:
            reconcile()
        for x in [ERROR, MALLOC, FREE, 0x1680cab]:
            registered(x, 'foundation')
        for x in [0x421a520, 0x421a3c0]:
            registered(x, 'l1-shared')
        registered(0x5b0c670, 'abci')
        compare(raw, rel)
        inspect(MAPPER, 340, {0x64: ERROR, 0x7b: MALLOC, 0xde: FREE, 0x146: FREE,
                              0x14f: resume}, {0x64: 0x12d})
        for path in PATHS:
            route(*path)
        reject('call destination mismatch', lambda: route(*PATHS[0], corrupt=True))
        reject('placed byte mismatch', lambda: compare(bytes([raw[0] ^ 1]) + raw[1:], rel))
