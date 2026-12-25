"""RE-006 #3915. Straight-line transfer of two successfully cloned participants."""
import struct
from join import check, decode, reject, sites, route

# Offsets in the journal, relative to the complete FDE or STT_FUNC.
# zero, clone, one, clone, end of last copy, common landing pad, prefix
CASES = {
    (False, False): (0x4fa, 0x50d, 0x577, 0x58d, 0x5ed, 0x976, 0xf0),
    (True, False): (0x663, 0x669, 0x6cd, 0x6de, 0x72f, 0xb52, 0x260),
    (False, True): (0x43c, 0x452, 0x4b7, 0x4c9, 0x532, 0x8b1, 0xb0),
    (True, True): (0x3d7, 0x3e8, 0x442, 0x450, 0x497, 0x7c7, 0x130),
}


def transfers(code, base, table, spot, relocations=None, read=None):
    rust = relocations is not None
    refs = {p: name for p, kind, add, name in relocations or [] if kind == 9 and add == -4}
    start, first, mark, second, end, pad, prefix = CASES[spot, rust]
    width = 296 if spot else 288
    count = ('r13' if spot else 'rbp') if rust else 'r14'
    narrow = 'ebp' if count == 'rbp' else count+'d'
    ins = decode(code, base)
    lsda, rows = sites(table)
    for pc in (first, second):
        route(ins, rows, pc, pad)
        reject(route, ins, rows, pc, pad+1)
    arg = pad + (8 if rust else 3)
    release = arg + 11
    check(ins[arg].op_str == f'rdi, [rsp + {prefix:#x}]' and ins[arg].mnemonic == 'lea'
          and ins[arg+8].mnemonic == 'mov' and ins[arg+8].op_str == 'rsi, '+count
          and ins[release].mnemonic == 'call', 'prefix arguments')
    if rust:
        check(any(p == release+1 and (kind, add) == (4, -4) and 'array..Guard' in name
                  for p, kind, add, name in relocations), 'guard RELA')
        check(refs.get(second+2) == 'duplicate', 'second clone binding')
        if spot:
            check(ins[first].op_str == 'rbp' and all(refs.get(p) == 'duplicate'
                  for p in (0xbd, 0x248, 0x4bd)), 'spot clone loads')
        else:
            check(refs.get(first-4) == 'duplicate' and ins[first].op_str == 'rax',
                  'perp clone load')
    else:
        check(ins[release].op_str == hex(0x5b12af0 if spot else 0x5b10200), 'slice address')
        check(all(ins[p].op_str == hex(0x50a8b10 if spot else 0x50a8630)
                  for p in (first, second)), 'clone destinations')

    if spot and not rust:
        # Both the initial fallthrough and the loop backedge set R13.
        # Slot six reaches the pending arm. Calls preserve R13 by ABI.
        table = ins[0x11b].address + ins[0x11b].size + ins[0x11b].disp
        entry, = struct.unpack('<i', read(table+24, 4))
        check(table+entry == base+0x514 and ins[0x12e].op_str == 'rax', 'pending arm')
        check(ins[0xafe].mnemonic == 'jne' and ins[0xafe].op_str == hex(base+0xd0),
              'loop backedge')
        for pc in (0xc7, 0xaf6):
            check(ins[pc].mnemonic == 'lea' and ins[pc].op_str == 'r13, [rsp + 0x7f0]',
                  'clone destination')
        for pc, i in ins.items():
            if 0xd0 <= pc <= 0x12e or 0x514 <= pc < first:
                check(not any(i.reg_name(r).startswith('r13') for r in i.regs_access()[1]),
                      'changed clone destination')

    def follow(decoded):
        reg = {'r13': 0x7f0} if spot and not rust else {}
        calls, sizes, paths = [], [], []
        pc = start
        while pc < end:
            check(pc in decoded, 'instruction boundary')
            i = decoded[pc]
            args = i.op_str.split(', ')
            if pc in (start, mark):
                check((i.mnemonic, args) == (('xor', [narrow, narrow]) if pc == start
                      else ('mov', [narrow, '1'])), 'initialized length')
                reg[count] = int(pc == mark)
            elif pc in (first, second):
                check(i.mnemonic == 'call' and reg.get(count) == len(paths)
                      and len(calls) == len(paths)*4 and reg.get('rdi') is not None,
                      'clone/count')
                paths.append([reg['rdi']])
            elif i.mnemonic == 'lea':
                check(args[1] == f'[rsp + {i.disp:#x}]', 'stack slot')
                reg[args[0]] = i.disp
            elif i.mnemonic == 'mov' and args[0] == 'edx':
                check(args[1] == hex(width), 'participant width')
                reg['edx'] = width
                sizes.append(pc)
            elif i.mnemonic == 'mov' and 'rip' in args[1]:
                if rust:
                    val = refs.get(pc+i.disp_offset)
                    check(val in ('duplicate', 'memcpy'), 'object reference')
                else:
                    check(i.address+i.size+i.disp == 0x64df508, 'node copy slot')
                    val = 'memcpy'
                reg[args[0]] = val
            elif i.mnemonic == 'mov':
                reg[args[0]] = reg.get(args[1])
            elif i.mnemonic == 'call':
                check(paths and reg.get(i.op_str) == 'memcpy' and reg.get('edx') == width
                      and reg.get('rsi') == paths[-1][-1] and isinstance(reg.get('rdi'), int),
                      'broken transfer')
                paths[-1].append(reg['rdi'])
                calls.append(pc)
            else:
                raise ValueError('unexpected instruction')
            if i.mnemonic == 'call':
                for r in ('rdi', 'rsi', 'edx', 'rax', 'rcx', 'r8', 'r9', 'r10', 'r11'):
                    reg.pop(r, None)
            pc += i.size
        check(pc == end and len(calls) == len(sizes) == 8 and len(paths) == 2
              and paths[0][:-1] == paths[1][:-1] and paths[0][-1] == prefix
              and paths[1][-1] == prefix+width, 'adjacent initialized slots')
        return paths, calls, sizes

    paths, calls, sizes = follow(ins)
    for pc in sizes + [mark]:
        changed = bytearray(code)
        changed[pc+ins[pc].size-1] ^= 1
        reject(follow, decode(bytes(changed), base))
    return dict(range=[start, end], instructions=code[start:end].hex(), paths=paths,
                copies=calls, sizes=sizes, width=width, clones=[first, second],
                pad=pad, cleanup=code[pad:release+ins[release].size].hex(),
                lsda=lsda, controls=11)
