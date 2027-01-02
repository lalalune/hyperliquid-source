"""Trace the argument cache and optionally directory ownership in Linux debug links."""
import argparse
from collections import defaultdict
import hashlib
from pathlib import Path
import struct
import subprocess

import capstone as cs
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG, X86_REG_RIP
from elftools.elf.elffile import ELFFile


def require(ok, why):
    if not ok:
        raise ValueError(why)


GET = 'node115_base::build_mode::cached_arguments'
CELL = 'node115_base::build_mode::ARGUMENTS'
OWNER = 'node115_db::owned_db_home::directory::OwnedDbDir::initialize_build_mode'
TARGET = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'


def initial():
    path = Path('artifacts/node/115/hl-node')
    require(hashlib.sha256(path.read_bytes()).hexdigest() == TARGET, 'node #115 digest')
    with path.open('rb') as file:
        elf = ELFFile(file)
        data = elf.get_section_by_name('.data')
        offset = 0x64f01c0 - data.header.sh_addr
        raw = data.data()[offset:offset+32]
        entries = [(slot, info, arg) for slot, info, arg in
                   struct.iter_unpack('<QQq', elf.get_section_by_name('.rela.dyn').data())
                   if 0x64f01c0 <= slot < 0x64f01e0]
    require(raw == struct.pack('<4Q', 0, 0, 0, 3) and entries == [(0x64f01c0, 8, 0x1568de0)],
            'initial unforced Once or pointer on #115')
    print('#115', TARGET, '0x64f01c0', raw.hex(), 'initializer 0x1568de0')
    return raw


def check(path, registry=False, byte_lock=False):
    symbols = defaultdict(list)
    at = defaultdict(list)
    inventory = subprocess.check_output(['nm', '-SC', '--defined-only', path], text=True)
    for line in inventory.splitlines():
        parts = line.split(maxsplit=3)
        if len(parts) != 4:
            continue
        start, size, kind, name = parts
        a, n = int(start, 16), int(size, 16)
        symbols[name].append((a, n, kind))
        at[a].append((name, n))

    def unique(name):
        require(len(symbols[name]) == 1, 'ambiguous symbol ' + name)
        return symbols[name][0]

    with path.open('rb') as file:
        elf = ELFFile(file)
        require(elf.header.e_machine == 'EM_X86_64' and elf.little_endian, 'Linux x86-64')
        sections = {}
        for name in ('.text', '.data', '.got'):
            sec = elf.get_section_by_name(name)
            sections[name] = sec.header.sh_addr, sec.data()
        rel = elf.get_section_by_name('.rela.dyn').data()
    relative = {}
    for slot, info, addend in struct.iter_unpack('<QQq', rel):
        if info == 8:
            require(slot not in relative, 'duplicate relocation')
            relative[slot] = addend

    def read(section, address, n):
        start, data = sections[section]
        offset = address - start
        require(0 <= offset and offset + n <= len(data), 'section extent')
        return data[offset:offset+n]

    dis = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    dis.detail = True

    def body(a, n):
        raw = read('.text', a, n)
        result = list(dis.disasm(raw, a))
        require(sum(i.size for i in result) == n, 'instruction coverage')
        print(f'body {a:#x} {n} {raw.hex()}')
        return result

    def rip(i):
        matches = [op.mem.disp for op in i.operands
                   if op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP]
        require(len(matches) == 1, 'RIP operand')
        return i.address + i.size + matches[0]

    def got(i):
        slot = rip(i)
        require(slot in relative and read('.got', slot, 8) == bytes(8), 'GOT binding')
        print(f'GOT {i.address:#x} -> {slot:#x} -> {relative[slot]:#x}')
        return relative[slot]

    print('sha256', hashlib.sha256(path.read_bytes()).hexdigest())
    db = 'node115_db::owned_db_home::'
    if registry:
        require(not any(name.startswith((db + 'registry::', db + 'singleton::'))
                        for name in symbols), 'standalone registration present')
    caches = [name for name, definitions in symbols.items()
              if name.endswith(('::ARGUMENTS', '::BUILD_MODE')) and
              any(k in 'dDbB' for _, _, k in definitions)]
    require(caches == [CELL], 'multiple argument caches')
    cell, n, _ = unique(CELL)
    require(n == 32 and read('.data', cell, 32) == initial(), 'uninitialized string and Once')
    require([p for p in range(cell, cell+n) if p in relative] == [cell], 'initializer relocation')
    print(f'cache {cell:#x} {n} {CELL}')
    owner, size, _ = unique(OWNER)
    entry = body(owner, size)
    require([i.mnemonic for i in entry] == ['push', 'call', 'pop', 'ret'], 'owner adapter')
    getter, size, _ = unique(GET)
    require(got(entry[1]) == getter, 'owner uses a different getter')
    code = body(getter, size)
    require([i.mnemonic for i in code[:4]] == ['push', 'lea', 'mov', 'call'] and
            code[1].op_str.startswith('rdi, ') and rip(code[1]) == cell and
            code[2].op_str.startswith('rax, ') and code[3].op_str == 'rax', 'force receiver')
    force = got(code[2])
    require(any('LazyLock' in name and name.endswith('::deref') for name, _ in at[force]),
            'lazy force')
    shim = relative[cell]
    # The CLI retains only the getter. Each native_state mode also fixes
    # which allocator-independent initializer and registry it must reach.
    if byte_lock or (not registry and 'node115_base::build_mode::from_env' in symbols):
        initializer, size, _ = unique('node115_base::build_mode::from_env')
        require(shim == initializer, 'argument factory address')
        calls = [i for i in body(initializer, size) if i.mnemonic == 'call']
        require(len(calls) == 1, 'argument factory')
        ctor = got(calls[0])
        require(any(n == 'node115_base::build_mode::summarize' for n, _ in at[ctor]),
                'argument iterator loop')
        print(f'PASS owner -> shared argument cache {cell:#x} -> from_env {shim:#x} -> summarize {ctor:#x}')
    else:
        names = [(name, size) for name, size in at[shim] if name.endswith('FnOnce::call_once')]
        require(len(names) == 1, 'initializer shim')
        ctor, _, _ = unique(CELL + '::{{closure}}')
        calls = [i for i in body(shim, names[0][1]) if i.mnemonic == 'call']
        require(calls and calls[0].operands[0].type == X86_OP_IMM and
                calls[0].operands[0].imm == ctor, 'initializer body')
        print(f'initializer {cell:#x} -> {shim:#x} -> {ctor:#x}')
        print('PASS one named cache and DB owner -> base getter -> LazyLock, initializer -> base closure')
    if not registry:
        return

    # The ordinary CLI link discards the native restore constructor. The test
    # executable keeps acquisition, last-owner release and exception cleanup.
    base = 'node115_base::registration::'
    token = base + 'Registration'
    directory = db + 'directory::OwnedDbDir'
    names, length, kind = unique(base + 'NAMES')
    require(length == 32 and kind in 'Bb', 'base registry layout')

    def drop_in_place(t):
        return 'core::ptr::drop_in_place<' + t + '>'

    def destructor(t):
        return '<' + t + ' as core::ops::drop::Drop>::drop'

    def references(source, dest, count, data=False):
        address, n, _ = unique(source)
        wanted, _, _ = unique(dest)
        code = body(address, n)
        hits = []
        for index, instr in enumerate(code):
            if not any(op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP
                       for op in instr.operands):
                continue
            if relative.get(rip(instr)) != wanted:
                continue
            require(got(instr) == wanted, source)
            if instr.mnemonic == 'mov':
                reg = instr.operands[0]
                require(reg.type == X86_OP_REG, 'GOT load')
                for call in code[index+1:index+10]:
                    if call.mnemonic == 'call':
                        break
                    require(reg.reg not in call.regs_access()[1] and
                            not call.group(cs.CS_GRP_JUMP), 'GOT value lost')
                else:
                    raise ValueError('no adjacent call')
                if data:
                    require(instr.reg_name(reg.reg) == 'rsi', 'mutex address argument')
                    jump = call.operands[0]
                    load = next(prev for prev in reversed(code[index+1:code.index(call)])
                                if jump.type == X86_OP_REG and jump.reg in prev.regs_access()[1])
                    require(load.mnemonic == 'mov' and
                            any(name.endswith('::mutex::Mutex<T>::lock')
                                for name, _ in at[got(load)]), 'mutex lock')
                else:
                    op = call.operands[0]
                    require(op.type == X86_OP_REG and op.reg == reg.reg, 'wrong indirect call')
            else:
                require(not data and instr.mnemonic == 'call', 'direct GOT call')
                call = instr
            hits.append((hex(instr.address), hex(call.address)))
        require(len(hits) == count, f'{source} -> {dest} expected {count}, found {hits}')
        print('references', source, dest, hits)

    references(directory + '::new', token + '::strict', 1)
    references(drop_in_place(directory), destructor(directory), 1)
    references(drop_in_place(directory), drop_in_place(token), 2)
    references(drop_in_place(token), destructor(token), 1)
    for operation in (token + '::strict', destructor(token)):
        if byte_lock:
            references(operation, base + 'names', 1)
        else:
            references(operation, base + 'NAMES', 1, data=True)
    if byte_lock:
        from byte_lock import trace
        get, n, _ = unique(base + 'names')
        path = body(get, n)
        require([i.mnemonic for i in path] == ['push', 'lea', 'lea', 'call', 'pop', 'ret'],
                'registry accessor')
        require(path[1].op_str.startswith('rdi, ') and rip(path[1]) == names
                and path[2].op_str.startswith('rsi, '), 'registry receiver')
        require(got(path[3]) == unique('lock_api::mutex::Mutex<R,T>::lock')[0], 'lock_api lock')
        trace(unique, at, body, got, references, token + '::strict', destructor(token))
    print(f'PASS {names:#x} shared registry on directory acquisition and release')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('path', type=Path)
    parser.add_argument('--registry', action='store_true',
                        help='check the historical std registry and closure in native_state')
    parser.add_argument('--byte-lock', action='store_true',
                        help='require the node registry and its parking_lot acquisition and release')
    args = parser.parse_args()
    check(args.path, args.registry or args.byte_lock, args.byte_lock)
