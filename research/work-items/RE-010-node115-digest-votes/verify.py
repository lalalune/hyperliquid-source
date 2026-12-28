#!/usr/bin/env python3
"""RE-010. Validate #115 vote payload, message encoding, recovery and tracker edges."""
import importlib.util
import json
from pathlib import Path
import struct
import sys

import capstone

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    'admission', HERE.parent / 'RE-010-node115-dispatch-admission/verify.py')
ad = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ad)
require, read = ad.require, ad.read

# Input to both digest builders is (u64, [u8;32]). Track individual
# instruction offsets relative to the entry, without masking either body.
VOTES = [
    (86, 0x2c16eb0, 0x283ad10, 0x38d2920, 0x3d98, 0x27606d0),
    (87, 0x2c19610, 0x294fdd0, 0x38d2b00, 0x3e50, 0x2760bc0),
]
SLOTS = {
    0x64e0ad8: 0x1536a90, 0x64e4d08: 0x2eabb50,
    0x64df510: 0x160b3a0, 0x64df518: 0x160bcd0,
    0x64df9d8: 0x632b660, 0x64df9e0: 0x632b7b0, 0x64df9e8: 0x632b480,
    0x64e6470: 0x3c3a3f0, 0x64e4f18: 0x3c3d240, 0x64e6478: 0x36ca5b0,
}
EXPECTED = {
    0x41d4610: {0x41d4656: 'mov edx, 2', 0x41d465b: 'call 0x3d50270',
                0x41d4693: 'mov rdx, qword ptr [r14]', 0x41d46a0: 'call 0x41ce7d0',
                0x41d474d: 'add r14, 8', 0x41d4774: 'mov esi, 0x42',
                0x41d4779: 'mov ecx, 0x20', 0x41d4781: 'xor r8d, r8d',
                0x41d4791: 'call 0x41c6110'},
    0x3d50270: {0x3d50289: 'cmp edx, 0x10', 0x3d5028f: 'mov ebp, 0x90',
                0x3d502bd: 'call 0x3d52310'},
    0x3d52310: {0x3d52353: 'and sil, 0xf', 0x3d52357: 'or sil, 0x90'},
    0x41ce7d0: {0x41ce8a5: 'call 0x3d517e0'},
    0x3d517e0: {0x3d517f0: 'cmp rdx, 0x100', 0x3d51810: 'test dl, dl',
                0x3d51825: 'mov byte ptr [rax + rsi], dl', 0x3d5183c: 'cmp rdx, 0x10000',
                0x3d5184a: 'call 0x3d51d10', 0x3d5185e: 'shr rax, 0x20',
                0x3d51869: 'call 0x3d51f40', 0x3d51880: 'call 0x3d520d0',
                0x3d51925: 'mov byte ptr [rax + rsi], 0xcc'},
    0x3d51d10: {0x3d51d37: 'mov byte ptr [rcx + rax], 0xcd', 0x3d51dc9: 'rol si, 8'},
    0x3d51f40: {0x3d51f67: 'mov byte ptr [rcx + rax], 0xce', 0x3d51ff9: 'bswap esi'},
    0x3d520d0: {0x3d520f8: 'mov byte ptr [rcx + rax], 0xcf', 0x3d5218c: 'bswap rsi'},
    0x2eabb50: {0x2eabb62: 'mov word ptr [rdi], 0x7830', 0x2eabb84: 'test r8b, r11b'},
    0x41c6110: {0x41c6126: 'cmp r14d, 0x20', 0x41c6133: 'cmp r14d, 0x100',
                0x41c6160: 'mov byte ptr [rax + rsi], 0xd9'},
    0x1536a90: {0x1536abe: 'movzx eax, byte ptr [rsi + 0x40]'},
}


def render():
    image = ad.load_image()
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    linked = {va: add for va, info, add in struct.iter_unpack(
        '<QQq', ad.part(image.blob, image.named['.rela.dyn'])) if info == 8}
    alphabet = read(image, 0x455d40, 16)
    require(alphabet == b'0123456789abcdef', 'hex alphabet')
    iv = read(image, 0x457ae0, 32)
    require(iv == bytes.fromhex('67e6096a85ae67bb72f36e3c3af54fa57f520e518c68059babd9831f19cde05b'),
            'SHA-256 initialization')
    roots = []
    observed = set()

    def check(start, exact, slots=(), required=()):
        begin, end = image.exact_fde(start)
        raw = read(image, start, end - start)
        ops = list(md.disasm(raw, start))
        require(begin == start and sum(i.size for i in ops) == len(raw), hex(start))
        seen = []
        places = []
        direct = []
        selected = []
        for op in ops:
            instruction = f'{op.mnemonic} {op.op_str}'
            row = dict(va=hex(op.address), offset=image.offset(op.address), raw=op.bytes.hex(),
                       instruction=instruction)
            keep = False
            if op.address in exact:
                require(exact[op.address] == instruction, f'{op.address:#x} {instruction}')
                keep = True
            if op.mnemonic == 'call' and op.bytes[0] == 0xe8:
                direct.append(int(op.op_str, 16))
                keep = True
            if 'rip' in op.op_str:
                addr = op.address + op.size + int.from_bytes(op.bytes[-4:], 'little', signed=True)
                if op.bytes[:2] == b'\xff\x15' and addr in SLOTS:
                    dest = linked[addr]
                    require(dest == SLOTS[addr] and image.exact_fde(dest)[0] == dest, 'slot')
                    row.update(slot=hex(addr), target=hex(dest))
                    observed.add(addr)
                    seen.append(addr)
                    keep = True
                elif addr in (0x455d40, 0x457ae0, 0x457af0):
                    row['data'] = hex(addr)
                    places.append(addr)
                    keep = True
            if keep:
                selected.append(row)
        require(set(exact) <= {i.address for i in ops}, 'instruction boundary')
        require(list(slots) == seen and set(required) <= set(direct), hex(start))
        if start in (0x38d2920, 0x38d2b00):
            require(places == [0x457ae0, 0x457af0], 'SHA data')
        if start == 0x2eabb50:
            require(0x455d40 in places, 'hex data')
        roots.append(dict(entry=hex(start), end=hex(end), size=len(raw), sha256=ad.digest(raw),
                          instruction_count=len(ops), sites=selected))

    for arm, outer, inner, hasher, state, tracker in VOTES:
        check(outer, {}, required=(*ad.HELPERS, inner))
        instructions = {
            0x1f: 'lea r12, [rsi + 0x28]', 0x23: 'mov r14, qword ptr [rsi + 0x20]',
            0x2c: 'movdqu xmm0, xmmword ptr [rsi]', 0x30: 'movdqu xmm1, xmmword ptr [rsi + 0x10]',
            0x51: f'call {hasher:#x}', 0x67: 'cmp byte ptr [rsp + 0x20], 1',
            0x73: 'mov cx, 0x7e', 0xce: 'cmp eax, 0xffff', 0xd5: 'mov cx, 0x12e',
            0xf9: 'movabs rax, 0xccccccccccccccc', 0x103: 'cmp r14, rax',
            0x111: f'lea rsi, [rdx + {state:#x}]', 0x183: f'call {tracker:#x}',
            0x192: 'cmp ecx, 0x1a2', 0x19a: 'mov byte ptr [rbx], 0xa',
            0x1a5: 'mov word ptr [rbx + 0x10], 0x154',
        }
        check(inner, {inner + off: op for off, op in instructions.items()}, [0x64e0ad8])
        check(hasher, {}, [0x64df510, 0x64df518], [0x41d4610])
        check(tracker, {}, [0x64e6470, 0x64e4f18, 0x64e6478])
    for start, sites in EXPECTED.items():
        slots = {0x41d4610: [0x64e4d08], 0x1536a90: [0x64df9d8, 0x64df9e0, 0x64df9e8]}
        check(start, sites, slots.get(start, ()))
    require(observed == SLOTS.keys(), 'unobserved slot')
    print(f'{len(roots)} complete FDEs, {len(observed)} linked slots')
    return json.dumps(dict(sha256=ad.SHA256, units='linked VA', alphabet=alphabet.decode(),
                           initial_state=iv.hex(), fdes=roots), indent=2) + '\n'


if __name__ == '__main__':
    path = HERE / 'records.json'
    result = render()
    if sys.argv[1:] == ['--write']:
        path.write_text(result, encoding="utf-8")
    require(path.read_bytes() == result.encode(), 'record drift')
