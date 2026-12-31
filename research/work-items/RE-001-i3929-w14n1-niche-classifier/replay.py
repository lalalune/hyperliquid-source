#!/usr/bin/env python3
"""Static #115 niche-classifier recovery; never executes captured instructions."""
import hashlib
import io
import json
import sys
import struct
from pathlib import Path
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile
from elftools.dwarf.callframe import FDE, CallFrameInfo

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
import byte_progress
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START, END = 0x3ef37b0, 0x3ef37c3
BODY = bytes.fromhex('b00131c9483b0e700931c048837e10011403c3')
EXPECTED = [('mov', 'al, 1'), ('xor', 'ecx, ecx'), ('cmp', 'rcx, qword ptr [rsi]'),
            ('jo', '0x3ef37c2'), ('xor', 'eax, eax'), ('cmp', 'qword ptr [rsi + 0x10], 1'),
            ('adc', 'al, 3'), ('ret', '')]

def require(condition, message):
    if not condition:
        raise AssertionError(message)

def authenticate(data):
    require(hashlib.sha256(data).hexdigest() == SHA, 'target identity')

def check_body(body):
    require(body == BODY, 'exact function bytes')
    ins = list(Cs(CS_ARCH_X86, CS_MODE_64).disasm(body, START))
    require([(x.mnemonic, x.op_str) for x in ins] == EXPECTED, 'decoded instructions')
    require(sum(x.size for x in ins) == END - START, 'complete decode')
    require(ins[-1].address == START + 18, 'branch lands on return')
    return ins

def check_ownership(windows):
    require(not [w for w in windows if w['target'] == 'node115'
                 and w['start'] < END and START < w['end']], 'current ownership overlap')

def flags_model(tag, length):
    # Interpret the two comparisons' x86 flags, not target execution.
    mask = (1 << 64) - 1
    result = (-tag) & mask
    of = bool(((0 ^ tag) & (0 ^ result)) >> 63)
    if of:
        return 1
    cf = length < 1
    return 3 + int(cf)

def recovered(tag, length):
    return 1 if tag == 1 << 63 else 4 if length == 0 else 3

def rejected(label, callback):
    try:
        callback()
    except AssertionError:
        return label
    raise AssertionError('control accepted: ' + label)

def main():
    data = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
    authenticate(data)
    elf = ELFFile(io.BytesIO(data))
    text = elf.get_section_by_name('.text')
    offset = text['sh_offset'] + START - text['sh_addr']
    require(text['sh_flags'] & 4 and START >= text['sh_addr'] and END <= text['sh_addr'] + text['sh_size'], 'executable range')
    ins = check_body(data[offset:offset + END - START])
    hdr = elf.get_section_by_name('.eh_frame_hdr')
    raw = hdr.data()
    require(raw[:4] == bytes.fromhex('011b033b'), 'unwind encoding')
    count = struct.unpack_from('<I', raw, 8)[0]
    require(len(raw) == 12 + 8 * count, 'unwind table bounds')
    entries = [struct.unpack_from('<ii', raw, 12 + 8 * i) for i in range(count)]
    matches = [hdr['sh_addr'] + f for a, f in entries if hdr['sh_addr'] + a == START]
    require(len(matches) == 1, 'unique unwind start')
    frame = elf.get_section_by_name('.eh_frame')
    cfi = CallFrameInfo(io.BytesIO(frame.data()), frame['sh_size'], frame['sh_addr'],
                        elf.get_dwarf_info().structs, for_eh_frame=True)
    fdes = [cfi._parse_entry_at(matches[0] - frame['sh_addr'])]
    require(isinstance(fdes[0], FDE) and fdes[0]['initial_location'] == START
            and fdes[0]['address_range'] == END - START, 'exact FDE extent')
    refs = sorted(r['r_offset'] for sec in elf.iter_sections() if sec['sh_type'] == 'SHT_RELA'
                  for r in sec.iter_relocations() if r['r_info_type'] == 8 and r['r_addend'] == START)
    require(refs == [105288032, 105288232, 105290912], 'relative data references')
    registry = byte_progress.load_registry(ROOT)
    check_ownership(registry['windows'])
    tags = [0, 1, (1 << 63) - 1, 1 << 63, (1 << 63) + 1, (1 << 64) - 1]
    lengths = [0, 1, 2, (1 << 63), (1 << 64) - 1]
    cases = [[t, n, flags_model(t, n)] for t in tags for n in lengths]
    require(all(v == recovered(t, n) for t, n, v in cases), 'boundary semantics')
    controls = [rejected('target identity mutation', lambda: authenticate(data[:-1] + bytes([data[-1] ^ 1])))]
    for i in range(len(BODY)):
        bad = bytearray(BODY); bad[i] ^= 1
        controls.append(rejected(f'body byte {i}', lambda: check_body(bytes(bad))))
    for a, b in [(START, END), (START - 1, START + 1), (END - 1, END + 1)]:
        controls.append(rejected(f'overlap {a:x}:{b:x}', lambda: check_ownership(
            registry['windows'] + [dict(target='node115', start=a, end=b)])))
    check_ownership([dict(target='node115', start=START - 1, end=START),
                     dict(target='node115', start=END, end=END + 1)])
    report = dict(target_sha256=SHA, start=hex(START), end=hex(END), file_offset=hex(offset),
                  body_hex=BODY.hex(), body_sha256=hashlib.sha256(BODY).hexdigest(),
                  fde_offset=hex(fdes[0].offset), relative_data_references=[hex(a) for a in refs],
                  instructions=[dict(va=hex(i.address), bytes=i.bytes.hex(), mnemonic=i.mnemonic,
                                     operands=i.op_str) for i in ins], cases=cases, rejected_controls=controls)
    expected = json.loads((HERE / 'findings.json').read_text())
    require(report == expected, 'focused findings changed')
    print(json.dumps(report, indent=2), flush=True)
    print('PASS: exact #115 FDE, bytes, CFG, data references, current non-ownership, 30 boundary cases, 23 rejected controls', flush=True)

if __name__ == '__main__':
    main()
