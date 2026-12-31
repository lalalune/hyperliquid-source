#!/usr/bin/env python3
"""RE-010. Check the central #115 routes and state/input boundaries."""
import argparse
import json
from pathlib import Path
import struct

import capstone

from verify import ad, require, digest

HERE = Path(__file__).resolve().parent
SLOTS = {
    0x64e7868: 0x36c8a10, 0x64e6a70: 0x44d7210, 0x64e7870: 0x3c3f420,
    0x64e7a80: 0x469fe90, 0x64e7f20: 0x469fa60,
    0x64e2068: 0x1690c60, 0x64eaae8: 0x4526e40,
    0x64e0f70: 0x15ed960, 0x64e0f78: 0x162a9a0, 0x64e0aa0: 0x16290d0,
}
CELLS = {11: (0x2bdab6c, 0x2c1d070), 16: (0x2bdaa9c, 0x2c06da0),
         41: (0x2bdad53, 0x2c103b0), 63: (0x2bdacb7, 0x2c1cbd0)}
CONSTANTS = {
    0x454770: struct.pack('<dd', 31557600, 300),
    0x4679d0: struct.pack('<iII', 0x7fffd6de, 86399, 999999999),
    0x60ea56: b'Staking user has no staked HYPE',
}
SITES = {
    0x2bda7d1: 'mov r15, rcx',
    0x2bda7d4: 'mov r12, rdx',
    0x2bda7d7: 'mov r13, rsi',
    0x2bdaa9c: 'add r15, 8',
    0x2bdaaa3: 'mov rsi, r13',
    0x2bdaaa6: 'mov rdx, r12',
    0x2bdaaa9: 'mov rcx, r15',
    0x2bdaaac: 'call 0x2c06da0',
    0x2bdab6c: 'add r15, 8',
    0x2bdab73: 'mov rsi, r13',
    0x2bdab76: 'mov rdx, r12',
    0x2bdab79: 'mov rcx, r15',
    0x2bdab7c: 'call 0x2c1d070',
    0x2bdacb7: 'add r15, 8',
    0x2bdacbe: 'mov rsi, r13',
    0x2bdacc1: 'mov rdx, r12',
    0x2bdacc4: 'mov rcx, r15',
    0x2bdacc7: 'call 0x2c1cbd0',
    0x2bdad53: 'add r15, 8',
    0x2bdad5a: 'mov rsi, r13',
    0x2bdad5d: 'mov rdx, r12',
    0x2bdad60: 'mov rcx, r15',
    0x2bdad63: 'call 0x2c103b0',
    0x2c1d081: 'mov qword ptr [rsp + 0xe0], rcx',
    0x2c1d089: 'mov r15, rdx',
    0x2c1d08c: 'mov r14, rsi',
    0x2c1d097: 'call 0x2a8ab70',
    0x2c1d312: 'call 0x2c202b0',
    0x2c1d317: 'cmp word ptr [rsp + 0x50], 0x1a2',
    0x2c1d31e: 'jne 0x2c1d413',
    0x2c1d34a: 'xor r8d, r8d',
    0x2c1d34d: 'call 0x2c206b0',
    0x2c1d352: 'cmp word ptr [rsp + 0x50], 0x1a2',
    0x2c1d359: 'jne 0x2c1d4a8',
    0x2c1d35f: 'mov rcx, qword ptr [rsp + 0xe0]',
    0x2c1d367: 'cmp byte ptr [rcx + 0x3d], 0',
    0x2c1d36b: 'je 0x2c1d4fe',
    0x2c1d371: 'add r14, 0x40a0',
    0x2c1d378: 'mov eax, dword ptr [rcx + 0x38]',
    0x2c1d37b: 'mov dword ptr [rsp + 0x44], eax',
    0x2c1d37f: 'movups xmm0, xmmword ptr [rcx + 0x28]',
    0x2c1d383: 'movups xmmword ptr [rsp + 0x34], xmm0',
    0x2c1d388: 'movdqu xmm0, xmmword ptr [r15]',
    0x2c1d38d: 'movdqa xmmword ptr [rsp + 0x20], xmm0',
    0x2c1d393: 'mov eax, dword ptr [r15 + 0x10]',
    0x2c1d397: 'mov dword ptr [rsp + 0x30], eax',
    0x2c1d3a0: 'lea rdx, [rsp + 0x20]',
    0x2c1d3a8: 'call qword ptr [rip + 0x38ca6d2]',
    0x2c1d3ae: 'cmp word ptr [rsp + 0x50], 0x1a2',
    0x2c1d3b5: 'je 0x2c1d540',
    0x2c1d40c: 'mov al, 0xf',
    0x2c1d4fe: 'mov eax, dword ptr [rcx + 0x38]',
    0x2c1d501: 'mov dword ptr [rsp + 0x30], eax',
    0x2c1d505: 'movups xmm0, xmmword ptr [rcx + 0x28]',
    0x2c1d509: 'movaps xmmword ptr [rsp + 0x20], xmm0',
    0x2c1d50e: 'movdqu xmm0, xmmword ptr [r15]',
    0x2c1d513: 'movdqu xmmword ptr [rsp + 0x34], xmm0',
    0x2c1d519: 'mov eax, dword ptr [r15 + 0x10]',
    0x2c1d51d: 'mov dword ptr [rsp + 0x44], eax',
    0x2c1d526: 'lea rdx, [rsp + 0x20]',
    0x2c1d52e: 'call 0x2c78640',
    0x2c1d533: 'cmp word ptr [rsp + 0x50], 0x1a2',
    0x2c1d53a: 'jne 0x2c1d3bb',
    0x2c1d540: 'mov al, 0xe',
    0x2c1d542: 'mov byte ptr [rbx], al',
    0x2c78651: 'mov eax, dword ptr [rdx + 0x10]',
    0x2c78658: 'movups xmm0, xmmword ptr [rdx]',
    0x2c78662: 'cmp rax, qword ptr [rsi + 0xfb0]',
    0x2c78669: 'jno 0x2c78731',
    0x2c786d9: 'mov edx, 0x14',
    0x2c786e1: 'call r14',
    0x2c78731: 'lea rdi, [rsi + 0xfb0]',
    0x2c78743: 'call 0x4556850',
    0x2c7874e: 'test rax, rax',
    0x2c78751: 'je 0x2c787a2',
    0x2c78753: 'mov edi, 0x1f',
    0x2c78763: 'movups xmm0, xmmword ptr [rip - 0x2669d05]',
    0x2c7876e: 'movups xmm0, xmmword ptr [rip - 0x2669d1f]',
    0x2c78778: 'mov word ptr [rbx], 0x16f',
    0x2c787a2: 'add rsi, 0x40a0',
    0x2c787ac: 'call qword ptr [rip + 0x386f76e]',
    0x469fbe8: 'mov word ptr [rbx], 0x16f',
    0x469fdec: 'mov word ptr [rcx], 0x16f',
    0x469fe53: 'mov word ptr [rcx], 0x1a2',
    0x46a0085: 'mov word ptr [rcx], 0x16f',
    0x46a0223: 'mov word ptr [rcx], 0x16f',
    0x46a02c0: 'mov word ptr [rcx], 0x1a2',
    0x2c06db1: 'mov r12, rcx',
    0x2c06db4: 'mov r15, rdx',
    0x2c06db7: 'mov rbp, rsi',
    0x2c07050: 'call 0x2c202b0',
    0x2c0708d: 'call 0x2c206b0',
    0x2c0709f: 'movzx r8d, byte ptr [rbp + 0xb9a]',
    0x2c070a7: 'add rbp, 0x3f08',
    0x2c070b6: 'mov rdx, r15',
    0x2c070b9: 'mov rcx, r12',
    0x2c070bc: 'call qword ptr [rip + 0x38e07a6]',
    0x2c070c4: 'cmp word ptr [rsp + 0x50], 0x1a2',
    0x2c070cb: 'je 0x2c07120',
    0x36c8a21: 'mov dword ptr [rsp + 0xc], r8d',
    0x36c8a26: 'mov qword ptr [rsp + 0x10], rdx',
    0x36c8a2f: 'movups xmm0, xmmword ptr [rcx + 0x40]',
    0x36c8a33: 'movups xmm1, xmmword ptr [rcx + 0x50]',
    0x36c8a37: 'movaps xmmword ptr [rsp + 0x160], xmm1',
    0x36c8a3f: 'movaps xmmword ptr [rsp + 0x150], xmm0',
    0x36c8a47: 'movups xmm0, xmmword ptr [rcx]',
    0x36c8a76: 'movups xmm0, xmmword ptr [rcx + 0xb0]',
    0x36c8a85: 'mov eax, dword ptr [rcx + 0xc0]',
    0x36c8a92: 'mov rax, qword ptr [rcx + 0xa0]',
    0x36c8aa1: 'movups xmm0, xmmword ptr [rcx + 0x60]',
    0x36c8aa5: 'movups xmm1, xmmword ptr [rcx + 0x70]',
    0x36c8aa9: 'movdqu xmm2, xmmword ptr [rcx + 0x80]',
    0x36c8ab1: 'movups xmm3, xmmword ptr [rcx + 0x90]',
    0x36c8ade: 'mov rsi, qword ptr [rsi + 0x68]',
    0x36c8ae5: 'je 0x36c90f2',
    0x36c8aee: 'add rcx, 0x40',
    0x36c8afa: 'mov rcx, qword ptr [rax + 0xa8]',
    0x36c8b20: 'lea r13, [rsp + 0x150]',
    0x36c8b69: 'mov edx, 0x20',
    0x36c8b6e: 'mov rdi, r13',
    0x36c8b71: 'call r15',
    0x36c8b94: 'je 0x36c8bc7',
    0x36c8bb4: 'jb 0x36c90f2',
    0x36c8bc7: 'mov r12, qword ptr [rsp + 0x138]',
    0x36c8bcf: 'movups xmm0, xmmword ptr [r12]',
    0x36c8bd4: 'movups xmm1, xmmword ptr [r12 + 0x10]',
    0x36c8bee: 'call qword ptr [rip + 0x2e19474]',
    0x36c8bf9: 'je 0x36c90f2',
    0x36c90f6: 'mov word ptr [rbx], 0x98',
    0x2c103c1: 'mov r15, rcx',
    0x2c103c4: 'mov r12, rdx',
    0x2c103c7: 'mov rbp, rsi',
    0x2c10664: 'call 0x2c202b0',
    0x2c1069d: 'call 0x2c206b0',
    0x2c106af: 'mov eax, dword ptr [r12 + 0x10]',
    0x2c106b4: 'mov dword ptr [rsp + 0x10], eax',
    0x2c106b8: 'movdqu xmm0, xmmword ptr [r12]',
    0x2c106be: 'movdqa xmmword ptr [rsp], xmm0',
    0x2c106c3: 'lea rsi, [rbp + 0xba0]',
    0x2c106ca: 'movzx edx, byte ptr [rbp + 0xb9a]',
    0x2c106d1: 'add rbp, 0x3f08',
    0x2c106dd: 'mov rcx, rsp',
    0x2c106e0: 'mov r8, r15',
    0x2c106e3: 'mov r9, rbp',
    0x2c106e6: 'call qword ptr [rip + 0x38d6384]',
    0x2c106ee: 'cmp word ptr [rsp + 0x60], 0x1a2',
    0x2c106f5: 'je 0x2c1074d',
    0x44d7221: 'mov r15, rcx',
    0x44d7227: 'mov r13, qword ptr [r8]',
    0x44d722a: 'mov rax, qword ptr [r8 + 8]',
    0x44d722e: 'mov rcx, qword ptr [r8 + 0x50]',
    0x44d723a: 'movups xmm0, xmmword ptr [r8 + 0x40]',
    0x44d7247: 'movups xmm0, xmmword ptr [r8 + 0x30]',
    0x44d7254: 'movups xmm0, xmmword ptr [r8 + 0x20]',
    0x44d7261: 'movdqu xmm0, xmmword ptr [r8 + 0x10]',
    0x44d7270: 'movabs rcx, 0xccccccccccccccc',
    0x44d727a: 'cmp r13, rcx',
    0x44d727d: 'jae 0x44d730e',
    0x44d7289: 'lea rbp, [r8 + 0x6c]',
    0x44d72ad: 'mov ecx, dword ptr [r8 + 0x68]',
    0x44d72b1: 'mov dword ptr [rsp + 0x11], ecx',
    0x44d72b5: 'movups xmm0, xmmword ptr [r8 + 0x58]',
    0x44d72ba: 'movups xmmword ptr [rsp + 1], xmm0',
    0x44d72bf: 'movdqu xmm0, xmmword ptr [rbp]',
    0x44d72c4: 'movdqu xmmword ptr [rsp + 0x15], xmm0',
    0x44d72ca: 'mov ecx, dword ptr [rbp + 0x10]',
    0x44d72cd: 'mov dword ptr [rsp + 0x25], ecx',
    0x44d72d1: 'mov qword ptr [rsp + 0x30], r13',
    0x44d72d6: 'mov qword ptr [rsp + 0x38], rax',
    0x44d72db: 'mov byte ptr [rsp], 5',
    0x44d72df: 'movzx edx, dl',
    0x44d72ed: 'call qword ptr [rip + 0x20137f5]',
    0x44d730e: 'mov word ptr [rbx], 0x154',
    0x44d7313: 'mov qword ptr [rbx + 8], r13',
    0x44d73b1: 'lea rsi, [rsp + 0x160]',
    0x44d73c1: 'call qword ptr [rip + 0x2009711]',
    0x2c1cbe1: 'mov r15, rcx',
    0x2c1cbe4: 'mov r12, rdx',
    0x2c1cbe7: 'mov rbp, rsi',
    0x2c1ce84: 'call 0x2c202b0',
    0x2c1ceb9: 'call 0x2c206b0',
    0x2c1cecb: 'mov eax, dword ptr [r12 + 0x10]',
    0x2c1ced0: 'mov dword ptr [rsp + 0x70], eax',
    0x2c1ced4: 'movdqu xmm0, xmmword ptr [r12]',
    0x2c1ceda: 'movdqa xmmword ptr [rsp + 0x60], xmm0',
    0x2c1cee0: 'movzx eax, byte ptr [rbp + 0xb9a]',
    0x2c1cee7: 'cmp al, 3',
    0x2c1cee9: 'jne 0x2c1cff0',
    0x2c1ceef: 'mov word ptr [rbx + 0x10], 0x91',
    0x2c1cff0: 'lea rdi, [rbp + 0xd88]',
    0x2c1cff7: 'mov ecx, dword ptr [rbp + 0x68]',
    0x2c1cffe: 'mov rcx, qword ptr [rbp + 0x60]',
    0x2c1d006: 'movzx edx, al',
    0x2c1d009: 'mov rsi, rsp',
    0x2c1d00c: 'lea rcx, [rsp + 0x60]',
    0x2c1d011: 'mov r8, r15',
    0x2c1d014: 'call qword ptr [rip + 0x38ca856]',
    0x2c1d01a: 'mov al, 0xe',
    0x2c1d01c: 'mov byte ptr [rbx], al',
    0x3c3f420: 'cmp byte ptr [r8 + 0x29], 0',
    0x3c3f425: 'je 0x3c3f598',
    0x3c3f434: 'mov rbx, rcx',
    0x3c3f437: 'mov r14, rdi',
    0x3c3f43a: 'dec dl',
    0x3c3f43e: 'cmp dl, 2',
    0x3c3f441: 'setb al',
    0x3c3f444: 'lea rcx, [rip - 0x37eacdb]',
    0x3c3f44b: 'movsd xmm0, qword ptr [rcx + rax*8]',
    0x3c3f45e: 'call qword ptr [rip + 0x28a1b0c]',
    0x3c3f4bb: 'call qword ptr [rip + 0x28a1ab7]',
    0x3c3f526: 'call qword ptr [rip + 0x28a1574]',
    0x3c3f52e: 'je 0x3c3f540',
    0x3c3f548: 'lea r15, [rip - 0x37d7b7f]',
    0x3c3f55e: 'add r14, 0x228',
    0x3c3f56d: 'mov rsi, r14',
    0x3c3f570: 'mov rdx, rbx',
    0x3c3f573: 'call 0x3cd7640',
    0x3c3f57b: 'call 0x3f166d0',
    0x3c3f584: 'mov dword ptr [rax + 0x10], ecx',
    0x3c3f58b: 'mov qword ptr [rax + 8], rcx',
    0x3c3f598: 'ret ',
    0x3f166e6: 'cmp dword ptr [rdi], 1',
    0x3f166ee: 'jne 0x3f16767',
    0x3f166f9: 'mov qword ptr [rsp + 8], 0',
    0x3f16702: 'mov dword ptr [rsp + 0x10], 0',
    0x3f1674f: 'call 0x370dea0',
    0x3f16767: 'lea rcx, [rbx + rbx*2]',
    0x3f1676b: 'lea rax, [rax + rcx*8]',
    0x3f1676f: 'add rax, 8',
    0x3f167bc: 'call 0x4545d00',
    0x3f167de: 'lea rax, [rbx + rbx*2]',
    0x3f167e2: 'shl rax, 4',
    0x3f167e9: 'add rax, 0x18',
}


def render():
    image = ad.load_image()
    core = (HERE.parent / 'RE-010-node115-link-staking-source/records.json').read_bytes()
    require(digest(core) == 'bf73a462c553ff8d060927cff3d39a172fa0766cd4431543ce1b890dea8ce4c8',
            'link core')
    source = ad.ROOT / 'src/node115-link-staking-state/lib.rs'
    require(digest(source.read_bytes()) ==
            'd29241b19845846abf7fc21f2c9c839bb3107ef5fb064782ba21178037489327', 'link state')
    scope = json.loads((ad.CLOSURE / 'records.json').read_bytes())['router_handler_fdes']
    dyn = {va: (info, add) for va, info, add in struct.iter_unpack(
        '<QQq', ad.part(image.blob, image.named['.rela.dyn'])) if va in SLOTS}
    require(set(dyn) == set(SLOTS), 'slots')
    bindings, constants, cells = [], [], []
    def checked(raw, expected, key):
        def accept(buf):
            require(buf == expected, key)
        accept(raw)
        try:
            accept(ad.mutate(raw, len(raw)-1))
        except ValueError:
            return
        raise ValueError(f'undetected mutation {key}')

    for slot, target in SLOTS.items():
        raw = struct.pack('<Qq', *dyn[slot])
        checked(raw, struct.pack('<Qq', 8, target), hex(slot))
        bindings.append(dict(slot=hex(slot), target=hex(target), info_addend=raw.hex()))
    for va, expected in CONSTANTS.items():
        raw = ad.read(image, va, len(expected))
        checked(raw, expected, hex(va))
        constants.append(dict(va=hex(va), raw=raw.hex()))
    table = 0x609f00
    for arm, (branch, entry) in CELLS.items():
        row = scope[arm]
        start, end = image.exact_fde(entry)
        require(row['index'] == arm and row['tag'] == hex(arm+0x86) and
                (start, end) == (int(row['start'], 16), int(row['end'], 16)), 'closure')
        cell = ad.read(image, table + arm*4, 4)
        checked(cell, struct.pack('<i', branch - table), f'arm {arm}')
        cells.append(dict(arm=arm, branch=hex(branch), target=hex(entry), cell=cell.hex()))

    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    roots, ops, buffers = [], {}, {}
    starts = {0x2bda7c0, 0x2c78640, 0x3cd7640, 0x3f166d0, *SLOTS.values()}
    starts.update(entry for _, entry in CELLS.values())
    for va in sorted(starts):
        start, end = image.exact_fde(va)
        raw = ad.read(image, va, end-start)
        buffers[va] = raw
        decoded = list(md.disasm(raw, start))
        require(va == start and sum(i.size for i in decoded) == len(raw), 'full decode')
        ops.update({i.address: i for i in decoded})
        roots.append(dict(start=hex(va), end=hex(end), sha256=digest(raw), count=len(decoded)))
    for record in json.loads(core)['windows'][2:4]:
        require(digest(buffers[int(record['start'], 16)]) == record['sha256'], 'link operation')
    selected = []

    def check(va, data):
        ins = next(md.disasm(data, va), None)
        require(ins and ins.size == len(data) and f'{ins.mnemonic} {ins.op_str}' == SITES[va],
                hex(va))

    for va in SITES:
        raw = bytes(ops[va].bytes)
        check(va, raw)
        selected.append(dict(va=hex(va), offset=image.offset(va), raw=raw.hex(), op=SITES[va]))
        try:
            check(va, ad.mutate(raw, len(raw)-1))
        except ValueError:
            continue
        raise ValueError(f'undetected operand mutation {va:#x}')
    print(f'{len(roots)} FDEs, {len(selected)} independently rejected instruction mutations')
    print(f'{len(cells)} switch, {len(bindings)} slot and {len(constants)} data controls')
    return dict(sha256=ad.SHA256, cells=cells, slots=bindings, constants=constants,
                fdes=roots, sites=selected)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    encoded = (json.dumps(render(), indent=2, sort_keys=True) + '\n').encode()
    path = HERE / 'paths.json'
    if args.write:
        path.write_bytes(encoded)
    require(path.read_bytes() == encoded, 'path record drift')
