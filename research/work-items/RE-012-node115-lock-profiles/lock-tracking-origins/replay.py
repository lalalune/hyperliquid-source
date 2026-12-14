#!/usr/bin/env python3
"""Print linked VAs and the original bytes for the selected #115 decision paths."""
from hashlib import sha256
from pathlib import Path
from struct import iter_unpack
import subprocess
import sys

sys.path.insert(0, 'tools')
from elf_index import sections
from fde_extents import eh_frame_records

target = Path('artifacts/node/115/hl-node')
image = target.read_bytes()
digest = sha256(image).hexdigest()
if digest != 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301':
    raise SystemExit('wrong node #115 artifact')
print('node #115 SHA-256', digest)
sec = {s['name']: s for s in sections(image)}
ranges = eh_frame_records(image)[1]


def read(address, size):
    for s in sec.values():
        i = address - s['address']
        if s['flags'] & 2 and s['type'] != 8 and 0 <= i <= s['size'] - size:
            offset = s['offset'] + i
            return image[offset:offset + size]
    raise ValueError(hex(address))


rela = sec['.rela.dyn']
writers = {}
for slot, info, addend in iter_unpack('<QQq', read(rela['address'], rela['size'])):
    if slot in (0x64e5c00, 0x64e70a0,):
        if info != 8 or slot in writers:
            raise ValueError('unexpected relocation at ' + hex(slot))
        writers[slot] = addend
if len(writers) != 2:
    raise ValueError('missing RELATIVE writer')
for slot, destination in sorted(writers.items()):
    print(f'{slot:#x} RELATIVE -> {destination:#x}')


# Half-open instruction selections. FDEs are unwind extents only.
for start, end in [
    (0x24b8537, 0x24b8542),
    (0x24b85aa, 0x24b85b2),
    (0x24b8652, 0x24b8740),
    (0x2503816, 0x2503821),
    (0x2503876, 0x250387e),
    (0x2503904, 0x250390f),
    (0x567c6ca, 0x567c6d5),
    (0x4fcaf76, 0x4fcafb6),
]:
    owner, = (r for r in ranges if r['start'] <= start < end <= r['end'])
    print(f"FDE {owner['start']:#x}..{owner['end']:#x}  slice {start:#x}..{end:#x}", flush=True)
    subprocess.run(['objdump', '-d', '-Mintel', '--insn-width=16',
                    f'--start-address={start}', f'--stop-address={end}', target], check=True)

# Capstone 5.0.7, as in the repository's static research workflow.
from collections import defaultdict
from struct import unpack_from
import capstone as cs
from capstone import x86_const as x

decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
decoder.detail = True
print('capstone', cs.__version__, 'x86-64 detail')
slot = 0x64e5c00
if writers[slot] != 0x47721f0:
    raise ValueError('observer factory changed')
text = sec['.text']
origin = text['address']
code = read(origin, text['size'])


def calls(encoding, destination):
    i = code.find(encoding)
    while i != -1:
        field = i + len(encoding)
        if field + 4 <= len(code):
            displacement, = unpack_from('<i', code, field)
            if origin + field + 4 + displacement == destination:
                yield origin + i
        i = code.find(encoding, i + 1)


sites = list(calls(b'\xff\x15', slot))
direct = list(calls(b'\xe8', writers[slot]))
print('slot candidates', len(sites), 'direct candidates', len(direct))
if len(sites) != 22 or direct:
    raise ValueError('unexpected observer census')
grouped = defaultdict(list)
for site in sites:
    fde, = (r for r in ranges if r['start'] <= site and site + 6 <= r['end'])
    grouped[fde['start'], fde['end']].append(site)
if len(grouped) != 11:
    raise ValueError('unexpected caller extent count')


def check_caller(body, start, pair):
    instructions = list(decoder.disasm(bytes(body), start))
    if sum(i.size for i in instructions) != len(body):
        raise ValueError('incomplete decode')
    indices = [j for j, i in enumerate(instructions) if i.address in pair]
    if len(indices) != 2 or not indices[0]:
        raise ValueError('expected two calls at instruction boundaries')
    for j, mode in zip(indices, (b'\xb9\x01\x00\x00\x00', b'\x31\xc9')):
        call = instructions[j]
        if (call.id != x.X86_INS_CALL or call.operands[0].type != x.X86_OP_MEM
                or call.operands[0].mem.base != x.X86_REG_RIP
                or call.address + call.size + call.operands[0].mem.disp != slot):
            raise ValueError('incorrect slot call')
        if instructions[j - 1].bytes != mode:
            raise ValueError('unexpected ECX mode')
    stores = [(j, i) for j, i in enumerate(instructions) if j > indices[1]
              and i.id == x.X86_INS_MOV and i.operands[0].type == x.X86_OP_MEM
              and i.operands[0].size == 4 and i.operands[1].type == x.X86_OP_IMM
              and i.operands[1].imm == 1_000_000_000]
    if len(stores) != 1:
        raise ValueError('expected one disabled origin')
    last, store = stores[0]
    mem = store.operands[0].mem
    placement = {x.X86_REG_R13: 0x128, x.X86_REG_R14: 0x128,
                 x.X86_REG_R15: 0x128, x.X86_REG_RSP: 0x498}
    if mem.index or mem.disp != placement.get(mem.base):
        raise ValueError('unexpected origin address')
    if any(i.group(cs.CS_GRP_JUMP) or i.group(cs.CS_GRP_RET)
           for i in instructions[indices[0]:last]):
        raise ValueError('intervening control transfer')
    return store, len(instructions)


rejected = 0
for (start, end), pair in sorted(grouped.items()):
    body = read(start, end - start)
    store, count = check_caller(body, start, pair)
    print(f'FDE {start:#x}..{end:#x} {count} insns SHA-256 {sha256(body).hexdigest()}')
    print(f'  mode 1 {pair[0]:#x}, mode 0 {pair[1]:#x}, {store.address:#x} {store.op_str}')
    # Change the slot displacement, first mode, destination offset and sentinel.
    for va in (pair[0] + 2, pair[0] - 4, store.address + store.disp_offset,
               store.address + store.imm_offset):
        mutated = bytearray(body)
        mutated[va - start] ^= 1
        try:
            check_caller(mutated, start, pair)
        except ValueError as error:
            print(f'  rejected {va:#x}: {error}')
            rejected += 1
        else:
            raise ValueError(f'accepted mutation at {va:#x}')
print('disabled origin stores', len(grouped), 'rejected controls', rejected)
