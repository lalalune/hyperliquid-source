#!/usr/bin/env python3
"""Verify the selected node115 CLI-to-executor call/relocation chain."""
from pathlib import Path
import struct
import sys

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / 'tools'))
import artifacts
import elf_index
import fde_extents

TARGET = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
ARTIFACT = 'artifacts/node/115/hl-node'
RANGES = {
    0x2cd8370: 0x2cd83af,
    0x2ae1690: 0x2ae27b2,
    0x2ae41e0: 0x2ae6d66,
    0x564cce0: 0x564cf36,
    0x5654bf0: 0x5655d5c,
}
DISPATCH_TARGETS = [
    0x2ae420b, 0x2ae5ff9, 0x2ae5fec, 0x2ae5482,
    0x2ae461d, 0x2ae520a, 0x2ae47ec, 0x2ae553e,
    0x2ae5b9f, 0x2ae5d84, 0x2ae4e81, 0x2ae4b92,
    0x2ae4d9e, 0x2ae57d9,
]


def expect(condition, message):
    if not condition:
        raise ValueError(message)


def mapped_bytes(data, sections, address, size):
    matches = [s for s in sections if s['type'] != 8 and s['address'] <= address
               and address + size <= s['address'] + s['size']]
    expect(len(matches) == 1, f'VA mapping is not unique: {address:#x}')
    section = matches[0]
    offset = section['offset'] + address - section['address']
    return data[offset:offset + size]


def direct_target(data, sections, address):
    raw = mapped_bytes(data, sections, address, 5)
    expect(raw[0] == 0xe8, f'expected direct CALL at {address:#x}')
    return address + 5 + struct.unpack_from('<i', raw, 1)[0]


def indirect_slot(data, sections, address):
    raw = mapped_bytes(data, sections, address, 6)
    expect(raw[:2] == b'\xff\x15', f'expected RIP-relative indirect CALL at {address:#x}')
    return address + 6 + struct.unpack_from('<i', raw, 2)[0]


def relative_addend(data, sections, slot):
    rela = [s for s in sections if s['name'] == '.rela.dyn']
    expect(len(rela) == 1 and rela[0]['size'] % 24 == 0, 'unexpected .rela.dyn layout')
    sec = rela[0]
    for offset in range(sec['offset'], sec['offset'] + sec['size'], 24):
        place, info, addend = struct.unpack_from('<QQq', data, offset)
        if place == slot:
            expect(info & 0xffffffff == 8 and info >> 32 == 0,
                   f'expected R_X86_64_RELATIVE at {slot:#x}')
            return addend
    raise ValueError(f'no dynamic relocation at {slot:#x}')


def table_base(data, sections, pc):
    insn = mapped_bytes(data, sections, pc, 7)
    expect(insn[:3] == bytes.fromhex('488d0d'), f'expected RIP-relative LEA at {pc:#x}')
    return pc + 7 + struct.unpack_from('<i', insn, 3)[0]


def verify_resume_arm(data, sections, state, start, field, helper):
    # Each resumable arm derives the inner object, polls it, and tests AL.
    prefix = bytes.fromhex('4c8db3') + struct.pack('<I', field) + bytes.fromhex('4c89f7')
    if state == 11:
        prefix += bytes.fromhex('4889742408')  # save RSI before calling this poller
    expect(mapped_bytes(data, sections, start, len(prefix)) == prefix,
           f'state {state}: inner object differs')
    call = start + len(prefix)
    expect(direct_target(data, sections, call) == helper, f'state {state}: poll target differs')
    pc = call + 5
    prefix = bytes.fromhex('84c07409b001b1') + bytes([state])
    expect(mapped_bytes(data, sections, pc, len(prefix)) == prefix,
           f'state {state}: return test or persisted state differs')
    jump = pc + len(prefix)
    raw = mapped_bytes(data, sections, jump, 5)
    expect(raw[0] == 0xe9 and jump + 5 + struct.unpack_from('<i', raw, 1)[0] == 0x2ae5e5d,
           f'state {state}: wrong state-store edge')


def verify(path):
    item = artifacts.manifest_item(ROOT, ARTIFACT)
    artifacts.check(path, item)
    expect(item['sha256'] == TARGET, 'artifact manifest target digest changed')
    data = Path(path).read_bytes()
    sections = elf_index.sections(data)

    _, fdes, _ = fde_extents.fde_extents(data)
    actual = {row['start']: row['end'] for row in fdes if row['start'] in RANGES}
    expect(actual == RANGES, f'selected FDE extent mismatch: {actual!r}')

    edges = [(0x2cd83a2, 0x2ae1690), (0x2ae1a47, 0x2ae41e0)]
    for source, target in edges:
        expect(direct_target(data, sections, source) == target,
               f'direct call target mismatch at {source:#x}')
    # Negative control: the verifier must reject a wrong expected destination.
    try:
        expect(direct_target(data, sections, 0x2cd83a2) == 0x2ae1691,
               'negative control was not rejected')
    except ValueError:
        pass
    else:
        raise ValueError('negative control unexpectedly accepted a corrupt target')

    expect(mapped_bytes(data, sections, 0x2ae41f4, 7) == bytes.fromhex('0fb6871a020000'),
           'dispatch byte load changed')
    expect(mapped_bytes(data, sections, 0x2ae41fb, 7) == bytes.fromhex('488d0de2feb1fd'),
           'dispatch table-base calculation changed')
    expect(mapped_bytes(data, sections, 0x2ae4202, 7) == bytes.fromhex('486304814801c8'),
           'dispatch table index calculation changed')
    # Include the final indirect jump in the independently bounded bytes.
    expect(mapped_bytes(data, sections, 0x2ae4209, 2) == bytes.fromhex('ffe0'),
           'dispatch indirect jump changed')
    resume_base = table_base(data, sections, 0x2ae41fb)
    command_base = table_base(data, sections, 0x2ae45a7)
    expect((resume_base, command_base) == (0x6040e4, 0x60411c), 'adjacent table bases changed')
    expect(mapped_bytes(data, sections, 0x2ae45ae, 9) == bytes.fromhex('486314914801caffe2'),
           'command dispatcher no longer indexes the second table relative to its own base')
    table = mapped_bytes(data, sections, resume_base, command_base - resume_base)
    actual_targets = [resume_base + word for (word,) in struct.iter_unpack('<i', table)]
    expect(actual_targets == DISPATCH_TARGETS, 'executor resume table differs')

    first_commands = mapped_bytes(data, sections, command_base, 8)
    command_targets = [command_base + word for (word,) in struct.iter_unpack('<i', first_commands)]
    expect(command_targets == [0x2ae45b7, 0x2ae5421], 'wrong targets for first two command words')
    expect(resume_base + struct.unpack_from('<i', first_commands)[0] == 0x2ae457f and
           mapped_bytes(data, sections, 0x2ae457b, 5) == bytes.fromhex('ba07000000'),
           'old slot 14 should land inside MOV EDX,7 when rebased incorrectly')

    arms = [
        (0x220, 0x2aeaef0), (0x220, 0x2aeaef0), (0x2d0, 0x2ae7fd0),
        (0x2b8, 0x2ae7fd0), (0x2b8, 0x2ae7fd0), (0x2b8, 0x2ae7fd0),
        (0x238, 0x2a90a50), (0x240, 0x2ae6d70), (0x278, 0x2ae6d70),
        (0x220, 0x2ae7fd0), (0x400, 0x2ae7fd0),
    ]
    for state, (offset, callee) in enumerate(arms, start=3):
        verify_resume_arm(data, sections, state, actual_targets[state], offset, callee)
    expect(mapped_bytes(data, sections, 0x2ae5e59, 10) == bytes.fromhex('b10131c0888b1a020000'),
           'normal exit or shared state store changed')
    for pc in (0x2ae65e5, 0x2ae669d, 0x2ae6981, 0x2ae6cd1):
        expect(mapped_bytes(data, sections, pc, 7) == bytes.fromhex('c6831a02000002'),
               f'unwind state write changed at {pc:#x}')

    calls = [(0x2ae42f5, 0x64e73c0, 0x564d700),
             (0x2ae437a, 0x64e73c8, 0x564cce0),
             (0x564ce57, 0x64ebcb0, 0x5654bf0)]
    for source, slot, target in calls:
        expect(indirect_slot(data, sections, source) == slot,
               f'indirect slot mismatch at {source:#x}')
        expect(relative_addend(data, sections, slot) == target,
               f'relative relocation addend mismatch at {slot:#x}')
    print('Verified 5 FDEs, 14 resume entries, 11 poll/return/state-store paths, 4 direct unwind stores, and the separate command table.')


if __name__ == '__main__':
    try:
        verify(ROOT / ARTIFACT)
    except (OSError, ValueError) as error:
        print(f'cli execution dispatch verification failed: {error}', file=sys.stderr)
        raise SystemExit(1)
