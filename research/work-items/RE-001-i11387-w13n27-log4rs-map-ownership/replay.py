#!/usr/bin/env python3
"""MIT. Static replay of two log4rs source-location ownership witnesses."""
import hashlib
import io
import json
import struct
from pathlib import Path

import capstone
import elftools
from elftools.elf.elffile import ELFFile
from elftools.dwarf.callframe import FDE

PACKET = Path(__file__).resolve().parent
DIGEST = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'

def digest(data):
    return hashlib.sha256(data).hexdigest()

def check_location(raw, pointer, path, expected):
    if not (len(raw) == 24):
        raise AssertionError()
    zero, length, line, column = struct.unpack('<QQII', raw)
    if not (zero == 0):
        raise AssertionError()
    if not ((pointer, length, line, column) == tuple(expected)):
        raise AssertionError()
    if not (path == b'/home/ubuntu/hl/code_Mainnet/z_vendor/log4rs/src/lib.rs'):
        raise AssertionError()
    if not (len(path) == length):
        raise AssertionError()

def rejected(fn):
    try:
        fn()
    except AssertionError:
        return
    raise AssertionError('negative control unexpectedly accepted')

def main():
    records = json.loads((PACKET / 'records.json').read_text())
    data = Path('artifacts/node/115/hl-node').read_bytes()
    if not (digest(data) == DIGEST == records['target_sha256']):
        raise AssertionError()
    elf = ELFFile(io.BytesIO(data))
    loads = [s for s in elf.iter_segments() if s['p_type'] == 'PT_LOAD']
    def read(va, length):
        seg, = [s for s in loads if s['p_vaddr'] <= va and va + length <= s['p_vaddr'] + s['p_filesz']]
        off = seg['p_offset'] + va - seg['p_vaddr']
        return data[off:off + length]
    relocs = {}
    for section in elf.iter_sections():
        if section['sh_type'] == 'SHT_RELA':
            for r in section.iter_relocations():
                if r['r_info_type'] == 8:
                    relocs[r['r_offset']] = r['r_addend']
    wanted = {r['start'] for r in records['sites']}
    fdes = {}
    for fde in elf.get_dwarf_info().EH_CFI_entries():
        if isinstance(fde, FDE) and fde['initial_location'] in wanted:
            if not (fde['initial_location'] not in fdes):
                raise AssertionError()
            fdes[fde['initial_location']] = fde['address_range']
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    print('target', DIGEST)
    print('Python static parser; pyelftools', elftools.__version__, 'capstone', capstone.__version__)
    for row in records['sites']:
        start, length = row['start'], row['length']
        if not (fdes[start] == length):
            raise AssertionError()
        body = read(start, length)
        if not (digest(body) == row['body_sha256']):
            raise AssertionError()
        insns = list(md.disasm(body, start))
        if not (sum(i.size for i in insns) == length):
            raise AssertionError()
        by_addr = {i.address: i for i in insns}
        loc = row['location_va']
        ip = row['xref_va']
        lea = by_addr[ip]
        if not (lea.mnemonic == 'lea' and lea.reg_name(lea.operands[0].reg) == 'rdx'):
            raise AssertionError()
        if not (lea.reg_name(lea.operands[1].mem.base) == 'rip'):
            raise AssertionError()
        if not (ip + lea.size + lea.operands[1].mem.disp == loc):
            raise AssertionError()
        if not (read(ip, 7).hex() == row['xref_hex']):
            raise AssertionError()
        expected = [row['path_va'], row['path_length'], row['line'], row['column']]
        path = read(relocs[loc], row['path_length'])
        raw = read(loc, 24)
        if not (raw.hex() == row['location_hex']):
            raise AssertionError()
        check_location(raw, relocs[loc], path, expected)
        # Exact instruction chain passes the Location as the third panic argument.
        if not (read(ip + 7, 5) == bytes.fromhex('be16000000')):
            raise AssertionError()
        call = by_addr[ip + 12]
        if not (call.mnemonic == 'call' and call.operands[0].type == capstone.x86.X86_OP_MEM):
            raise AssertionError()
        got = call.address + call.size + call.operands[0].mem.disp
        if not (got == row['panic_got'] and relocs[got] == row['panic_destination']):
            raise AssertionError()
        if not (read(call.address + call.size, 2) == bytes.fromhex('0f0b')):
            raise AssertionError()
        msg = by_addr[ip - 7]
        if not (msg.mnemonic == 'lea' and msg.reg_name(msg.operands[0].reg) == 'rdi'):
            raise AssertionError()
        msg_va = msg.address + msg.size + msg.operands[1].mem.disp
        if not (msg_va == row['message_va']):
            raise AssertionError()
        if not (read(msg_va, 22).decode() == row['message']):
            raise AssertionError()
        rejected(lambda: check_location(raw, relocs[loc] + 1, path, expected))
        rejected(lambda: check_location(raw, relocs[loc], path[:-1], expected))
        for field in (8, 16, 20):
            corrupt = bytearray(raw)
            corrupt[field] ^= 1
            rejected(lambda: check_location(corrupt, relocs[loc], path, expected))
        other = next(r for r in records['sites'] if r['start'] != start)
        rejected(lambda: check_location(read(other['location_va'],24), relocs[loc], path, expected))
        for offset in range(length):
            corrupt = bytearray(body)
            corrupt[offset] ^= 1
            rejected(lambda: assert_hash(corrupt, row['body_sha256']))
        print(hex(start), 'FDE length', length, '-> log4rs/src/lib.rs:%d:%d' % (row['line'],row['column']))
        print('location', hex(loc), 'xref', hex(ip), 'message', repr(row['message']))
        print('PASS: full decode, FDE extent, RELATIVE pointer, panic arguments; boundary/tuple controls and every body-byte mutation rejected')
    print('No captured code executed. No source reconstruction, version, feature or fork-exclusion claim.')

def assert_hash(data, expected):
    if not (digest(data) == expected):
        raise AssertionError()

if __name__ == '__main__':
    main()
