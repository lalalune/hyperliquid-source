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
    assert len(raw) == 24
    zero, length, line, column = struct.unpack('<QQII', raw)
    assert zero == 0
    assert (pointer, length, line, column) == tuple(expected)
    assert path == b'/home/ubuntu/hl/code_Mainnet/z_vendor/log4rs/src/lib.rs'
    assert len(path) == length

def rejected(fn):
    try:
        fn()
    except AssertionError:
        return
    raise AssertionError('negative control unexpectedly accepted')

def main():
    records = json.loads((PACKET / 'records.json').read_text())
    data = Path('artifacts/node/115/hl-node').read_bytes()
    assert digest(data) == DIGEST == records['target_sha256']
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
            assert fde['initial_location'] not in fdes
            fdes[fde['initial_location']] = fde['address_range']
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    print('target', DIGEST, flush=True)
    print('Python static parser; pyelftools', elftools.__version__, 'capstone', capstone.__version__, flush=True)
    for row in records['sites']:
        start, length = row['start'], row['length']
        assert fdes[start] == length
        body = read(start, length)
        assert digest(body) == row['body_sha256']
        insns = list(md.disasm(body, start))
        assert sum(i.size for i in insns) == length
        by_addr = {i.address: i for i in insns}
        loc = row['location_va']
        ip = row['xref_va']
        lea = by_addr[ip]
        assert lea.mnemonic == 'lea' and lea.reg_name(lea.operands[0].reg) == 'rdx'
        assert lea.reg_name(lea.operands[1].mem.base) == 'rip'
        assert ip + lea.size + lea.operands[1].mem.disp == loc
        assert read(ip, 7).hex() == row['xref_hex']
        expected = [row['path_va'], row['path_length'], row['line'], row['column']]
        path = read(relocs[loc], row['path_length'])
        raw = read(loc, 24)
        assert raw.hex() == row['location_hex']
        check_location(raw, relocs[loc], path, expected)
        # Exact instruction chain passes the Location as the third panic argument.
        assert read(ip + 7, 5) == bytes.fromhex('be16000000')
        call = by_addr[ip + 12]
        assert call.mnemonic == 'call' and call.operands[0].type == capstone.x86.X86_OP_MEM
        got = call.address + call.size + call.operands[0].mem.disp
        assert got == row['panic_got'] and relocs[got] == row['panic_destination']
        assert read(call.address + call.size, 2) == bytes.fromhex('0f0b')
        msg = by_addr[ip - 7]
        assert msg.mnemonic == 'lea' and msg.reg_name(msg.operands[0].reg) == 'rdi'
        msg_va = msg.address + msg.size + msg.operands[1].mem.disp
        assert msg_va == row['message_va']
        assert read(msg_va, 22).decode() == row['message']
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
        print(hex(start), 'FDE length', length, '-> log4rs/src/lib.rs:%d:%d' % (row['line'],row['column']), flush=True)
        print('location', hex(loc), 'xref', hex(ip), 'message', repr(row['message']), flush=True)
        print('PASS: full decode, FDE extent, RELATIVE pointer, panic arguments; boundary/tuple controls and every body-byte mutation rejected', flush=True)
    print('No captured code executed. No source reconstruction, version, feature or fork-exclusion claim.', flush=True)

def assert_hash(data, expected):
    assert digest(data) == expected

if __name__ == '__main__':
    main()
