"""Offline RE-006 tag-6 -> u32 search and independently placed guard calls."""
from hashlib import sha256
import json
from pathlib import Path
import shutil
from struct import iter_unpack, unpack_from
import subprocess

import capstone
from elftools.elf.elffile import ELFFile

BASE = Path("research/work-items/RE-010-i3912-action-wire-len-guards-wave1")
BUILD = Path("work/036build")
TARGET = Path("artifacts/node/115/hl-node")
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SEARCH = 0x35bf500
ROUTES = [(0x2c47660, 0x24a47c0, 0x2c440c0),
          (0x55aca20, 0x57c7e10, 0x55a5f10),
          (0x55b2720, 0x57c7e10, 0x55a6750)]


def check(ok, why):
    if not ok:
        raise ValueError(why)


def build():
    BUILD.mkdir(parents=True, exist_ok=True)
    for name in ('Cargo.toml', 'Cargo.lock', 'common.rs', 'outlined_guards.rs'):
        if not (BUILD / name).exists() or (BUILD / name).read_bytes() != (BASE / name).read_bytes():
            shutil.copyfile(BASE / name, BUILD / name)
    src = (BASE / 'inline_guards.rs').read_text()
    for old, new in [('L1Map<String, u64>', 'L1Map<String, u32>'),
                     ('guard_l1_str_u64', 'guard_l1_str_u32'), ('i as u64', 'i as u32')]:
        src = src.replace(old, new)
    source = BUILD / 'inline_guards.rs'
    if not source.exists() or source.read_text() != src:
        source.write_text(src)
    for mode, args in [('rustc', ['-Csave-temps']), ('test', ['--test-threads=1'])]:
        run = subprocess.run(['cargo', '+1.95.0', mode, '-j2', '--offline', '--locked',
                        '--release', '--bin', 'inline_guards', '--', *args],
                       cwd=BUILD, check=True, stdout=subprocess.PIPE, text=True)
        if mode == 'test':
            print(*[line for line in run.stdout.splitlines() if line.startswith('test ') and ' ... ok' in line], sep='\n')
    funcs = {}
    for obj in (BUILD / 'target/release/deps').glob('inline_guards-*.inline_guards.*rcgu.o'):
        with obj.open('rb') as stream:
            elf = ELFFile(stream)
            for sec in elf.iter_sections():
                if not sec.name.startswith('.rela.text.'):
                    continue
                name = sec.name[len('.rela.text.'):]
                if 'guard_l1_str_u32' not in name and 'dying_next' not in name:
                    continue
                syms = elf.get_section(sec['sh_link'])
                rels = [(r['r_offset'], r['r_info_type'], r['r_addend'],
                         syms.get_symbol(r['r_info_sym']).name) for r in sec.iter_relocations()]
                funcs[name] = elf.get_section(sec['sh_info']).data(), sorted(rels)
    guard, = [s for s in funcs if 'guard_l1_str_u32' in s]
    helper, = {s for _, t, _, s in funcs[guard][1] if t == 4}
    check('dying_next' in helper, 'PLT symbol')
    for sym in (guard, helper):
        body, rels = funcs[sym]
        print(sym, len(body), body.hex())
        for off, typ, add, dest in rels:
            print(hex(off), {4: 'PLT32', 9: 'GOTPCREL', 2: 'PC32'}[typ], add, dest)
    return funcs[guard], funcs[helper], helper


def fdes(elf):
    sec = elf.get_section_by_name('.eh_frame')
    data = sec.data()
    rows = {}
    with open('work/index/node-115-fde.tsv') as index:
        next(index)
        for line in index:
            lo, hi, _, _, ptr, cie, *_ = line.split()
            rows[int(lo, 16)] = tuple(int(v, 16) for v in (hi, ptr, cie))

    def extent(start):
        end, ptr, cie = rows[start]
        size, back, delta, span = unpack_from('<IIiI', data, ptr - sec['sh_addr'])
        check(size >= 12 and ptr + 4 - back == cie and ptr + 8 + delta == start
              and start + span == end, 'FDE ' + hex(start))
        return end
    return extent


def route(dispatch, guard, pair, decode, ro, ro_va, corrupt=False):
    ins = decode(dispatch)
    check(ins[dispatch+17] == 'mov r8, rcx' and
          ins[dispatch+71] == 'mov qword ptr [rsp + 0x10], r8', 'action spill')
    entries = []
    for pc, op in ins.items():
        if op != 'mov r10, qword ptr [rsp + 0x10]':
            continue
        check(ins[pc+5] == 'movzx eax, byte ptr [r10]' and
              ins[pc+9].startswith('lea rcx, [rip - ') and
              ins[pc+16] == 'movsxd rax, dword ptr [rcx + rax*4]' and
              ins[pc+20] == 'add rax, rcx' and ins[pc+23] == 'jmp rax', 'dispatch')
        base = pc + 16 - int(ins[pc+9].split()[-1][:-1], 16)
        table = bytearray(ro[base-ro_va:base-ro_va+32])
        if corrupt:
            table[24:28] = table[28:32]
        arm = base + unpack_from('<i', table, 24)[0]
        check(ins.get(arm+0x62) == f'call {guard:#x}', 'tag 6 guard edge')
        entries.append((base, arm))
    check(len(entries) == 2 and entries[0] == entries[1], 'two dispatch sites')
    base, arm = entries[0]
    # Select the two payload transfers and control edges in the success arm.
    path = [op for addr, op in ins.items() if arm <= addr <= arm+0xf0]
    flow = [op for op in path if op.startswith(('call ', 'j', 'cmp ', 'lea ', 'movd', 'movz', 'mov rsi'))]
    check(flow == [
        'movdqu xmm0, xmmword ptr [r10 + 8]', 'movdqu xmm1, xmmword ptr [r10 + 0x18]',
        'movdqa xmmword ptr [rsp + 0x460], xmm1', 'movdqa xmmword ptr [rsp + 0x450], xmm0',
        'lea rdi, [rsp + 0xf0]', 'lea rsi, [rsp + 0x450]', f'call {guard:#x}',
        'movzx eax, word ptr [rsp + 0xf0]', 'cmp eax, 0x1a2', f'jne {arm+0xcb5:#x}',
        'movdqu xmm0, xmmword ptr [rsp + 0xf8]', 'movdqu xmm1, xmmword ptr [rsp + 0x108]',
        'movdqu xmmword ptr [rsp + 0x1a6], xmm1', 'movdqu xmmword ptr [rsp + 0x196], xmm0',
        'movdqa xmmword ptr [rsp + 0x470], xmm0', 'movdqa xmmword ptr [rsp + 0x480], xmm1',
        'lea rdi, [rsp + 0x70]', 'lea rdx, [rsp + 0x470]',
        'mov rsi, qword ptr [rsp + 0x50]', f'call {pair:#x}'], 'payload path')
    check(arm+0xcb5 in ins, 'guard failure destination')
    p = decode(pair)
    check(not any('r12' in op for a, op in p.items()
                  if pair+0x186 <= a < pair+0x28a), 'key clobber')
    for off, op in {
        0x31: 'mov rdi, qword ptr [rdx]', 0x38: 'mov r9, qword ptr [rdx + 0x10]',
        0x3c: 'mov rdx, qword ptr [rdx + 0x18]', 0x122: 'shl rcx, 5',
        0x137: 'mov r12d, dword ptr [rdi + rcx + 0x18]',
        0x143: 'lea rsi, [rsp + 0x58]', 0x14d: 'mov rcx, qword ptr [rsp + 0xa0]',
        0x160: 'mov rdx, qword ptr [rsp + 0xb0]',
        0x17e: 'mov r12d, dword ptr [rcx + rdx*4 + 0x110]',
        0x28a: 'mov dword ptr [rsp + 0x110], r12d',
        0x292: 'cmp r12d, 0x32', 0x296: f'jb {pair+0x2ed:#x}',
        0x298: 'cmp qword ptr [r14 + 0x30], rbx', 0x29c: f'jne {pair+0x2d0:#x}',
        0x29e: 'mov rsi, qword ptr [r14 + 0x38]', 0x2a2: 'test rsi, rsi',
        0x2a5: f'je {pair+0x64e:#x}', 0x2ab: 'mov rdx, qword ptr [r14 + 0x40]',
        0x2b2: 'lea rcx, [rsp + 0x110]', 0x2ba: f'call {SEARCH:#x}',
        0x2bf: 'cmp byte ptr [rsp + 0xa0], 0', 0x2c7: f'je {pair+0x2ed:#x}',
    }.items():
        check(p[pair+off] == op, f'{pair+off:#x} {p[pair+off]}')
    peer = int(p[pair+0x148].removeprefix('call '), 16)
    check(list(p.values()).count(f'call {peer:#x}') == 5, 'iterator witnesses')
    print(f'{dispatch:#x} table={base:#x} tag6={arm:#x} guard={guard:#x} '
          f'pair={pair:#x} next={peer:#x} search_site={pair+0x2ba:#x}')
    return peer


def differences(obj, addr, target, symbols):
    code, rels = obj
    check(len(code) == len(target), 'extent')
    fields = set()
    bad = set()
    unknown = set()
    for off, typ, add, sym in rels:
        field = set(range(off, off+4))
        check(not fields & field and add == -4 and code[off:off+4] == bytes(4), 'RELA')
        fields |= field
        if (typ, sym) not in symbols:
            unknown |= field
            continue
        value = symbols[typ, sym] + add - (addr + off)
        for j, byte in enumerate(value.to_bytes(4, 'little', signed=True)):
            if byte != target[off+j]:
                bad.add(off+j)
    bad |= {i for i, (x, y) in enumerate(zip(code, target)) if i not in fields and x != y}
    return bad, unknown


def main():
    check(sha256(TARGET.read_bytes()).hexdigest() == DIGEST, 'target')
    print('node115', DIGEST)
    with TARGET.open('rb') as stream:
        elf = ELFFile(stream)
        extent = fdes(elf)
        text = elf.get_section_by_name('.text')
        code, va = text.data(), text['sh_addr']
        ro = elf.get_section_by_name('.rodata')
        data, start = ro.data(), ro['sh_addr']
        got, = [pos for pos, info, add in iter_unpack('<QQq', elf.get_section_by_name('.rela.dyn').data())
                if info == 8 and add == 0x635de30]
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)

    def body(addr):
        return code[addr-va:extent(addr)-va]

    def decode(addr):
        ops = {i.address: (i.mnemonic+' '+i.op_str).strip() for i in cs.disasm(body(addr), addr)}
        check(max(ops) >= extent(addr)-15, 'decode')
        return ops

    check(decode(SEARCH)[SEARCH+3] == 'mov ecx, dword ptr [rcx]', 'search key')
    peers = {}
    for d, g, p in ROUTES:
        witness = route(d, g, p, decode, data, start)
        check(peers.setdefault(g, witness) == witness, 'peer disagreement')
    try:
        route(*ROUTES[0], decode, data, start, corrupt=True)
    except ValueError as error:
        check(str(error) == 'tag 6 guard edge', 'wrong control')
        print('rejected tag 7 entry substituted for tag 6')
    else:
        raise ValueError('missed table corruption')

    guard, helper, symbol = build()
    print('sdallocx GOT', hex(got))
    names = {(9, '_rjem_sdallocx'): got}
    baseline = {r['start']: r for r in json.loads(
        Path('research/catalogue/byte-coverage.json').read_bytes())['windows']
        if r['start'] in set(peers) | set(peers.values())}
    wave = Path("research/work-items/RE-002-node115-wave20-mono-link")
    linked = (wave / "linked-code.bin").read_bytes()
    prior = json.loads((wave / "linked-comparison.json").read_text())
    check(prior['target_sha256'] == DIGEST and
          sha256(linked).hexdigest() == prior['linked_sha256'], 'wave20')
    for addr, peer in peers.items():
        check(baseline[peer]['raw_equal'] and 'dying_next' in baseline[peer]['label']
              and sha256(body(peer)).hexdigest() == baseline[peer]['target_body_sha256'], 'helper identity')
        bad, unknown = differences(helper, peer, body(peer), names)
        row, = [r for r in prior['records'] if r['id'] == baseline[peer]['id']]
        offset = row['offset']
        check(row['length'] == 938 and body(peer) == linked[offset:offset+938], 'wave20 bytes')
        check(len(unknown) == 16 and len(bad) == 781, 'local helper layout changed')
        print(f'{peer:#x} wave20=938/938 local_diff={len(bad)} deferred={len(unknown)}')
        record, = [r for r in json.loads((BASE / 'records.json').read_text())['records']
                   if r['id'] == baseline[addr]['id']]
        pos = record['source_offset']
        registered = (BASE / 'bodies.bin').read_bytes()[pos:pos+525]
        check(sha256(registered).hexdigest() == record['source_body_sha256'] and
              baseline[addr]['raw_equal_bytes'] == 517, 'registered source')
        old = [i for i, (x, y) in enumerate(zip(registered, body(addr))) if x != y]
        check(old == [415, 416, 417, 418, 455, 456, 457, 458], 'registered gaps changed')
        other, = set(peers.values()) - {peer}
        for candidate in (other, peer):
            bad, unknown = differences(guard, addr, body(addr), {**names, (4, symbol): candidate})
            check(not unknown and (bad == set(old) if candidate == other else not bad), 'placement')
            print(f'{addr:#x} next={candidate:#x} registered_diff={old} '
                  f'equal={525-len(bad)}/525 diff={sorted(bad)}')


if __name__ == '__main__':
    main()
