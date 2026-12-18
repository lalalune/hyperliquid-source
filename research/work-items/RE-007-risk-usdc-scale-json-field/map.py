"""#115 Clearinghouse field 14 map path. Static ELF checks only."""
import json
from pathlib import Path
import struct

from verify import ELFFile, NODE, PARENT, TUPLE, compare, decode, require, sha, tier

MATCH = 0x2747080
TABLE = 0x5d1a90


def dispatch(table):
    arms = [TABLE+x for x in struct.unpack('<20i', table)]
    require(arms[14] == 0x1f5e759 and len(set(arms)) == 20, 'dispatch')
    return arms


def main():
    data = NODE.read_bytes()
    require(sha(data) == tier['SHA'], 'digest')
    print('RE-007 #3916 risk node #115', sha(data))
    import io
    elf = ELFFile(io.BytesIO(data))
    fdes = {r['start']: r for r in tier['eh_frame_records'](data)[1]}

    def read(va, n):
        off, = elf.address_offsets(va, n)
        return data[off:off+n]

    require(fdes[PARENT]['end'] == 0x1f62ecc and fdes[MATCH]['end'] == MATCH+908, 'FDE')
    old = Path('research/work-items/RE-001-i3925-vaults-relationship-json')
    row = json.loads((old/'census.json').read_bytes())['windows'][0]
    stats = compare((old/'bodies.bin').read_bytes()[:908], read(MATCH, 908), row['relocations'])
    require(row['start'] == MATCH and stats['relocation_qualified'], 'key reader')
    print(hex(MATCH), stats)
    table = read(TABLE, 80)
    print(hex(TABLE), table.hex(), list(map(hex, dispatch(table))))
    tier['reject']('dispatch', dispatch, tier['flip'](table, 14*4))
    ins = {x.address: x for x in decode(read(PARENT, fdes[PARENT]['end']-PARENT), PARENT)}

    def check(site, mnemonic, operand):
        x = ins[site]
        print(hex(site), x.bytes.hex(), x.mnemonic, x.op_str)
        require(x.mnemonic == mnemonic and x.op_str == operand, 'instruction')

    def ref(site, target, expected):
        x = ins[site]
        require(x.mnemonic == 'lea' and x.address+x.size+x.disp == target, 'xref')
        require(read(target, len(expected)) == expected, 'literal')
        print(hex(site), x.bytes.hex(), hex(target), expected)

    check(0x1f5e588, 'mov', 'qword ptr [rsp + 0x188], 0')
    check(0x1f5e66b, 'call', hex(MATCH))
    check(0x1f5e670, 'cmp', 'byte ptr [rsp + 0xeb8], 1')
    check(0x1f5e678, 'je', '0x1f5f9ae')
    check(0x1f5e67e, 'movzx', 'eax, byte ptr [rsp + 0xeb9]')
    ref(0x1f5e686, TABLE, table)
    check(0x1f5e68d, 'movsxd', 'rax, dword ptr [rcx + rax*4]')
    check(0x1f5e691, 'add', 'rax, rcx')
    check(0x1f5e694, 'jmp', 'rax')
    check(0x1f5e759, 'cmp', 'qword ptr [rsp + 0x188], 0')
    check(0x1f5e762, 'jne', '0x1f60eda')
    check(0x1f5e45c, 'movabs', 'rbp, 0x100002600')
    check(0x1f5e787, 'cmp', 'rsi, 0x3a')
    check(0x1f5e78b, 'ja', '0x1f61999')
    check(0x1f5e791, 'bt', 'rbp, rsi')
    check(0x1f5e795, 'jae', '0x1f5ef07')
    check(0x1f5ef07, 'cmp', 'rsi, 0x3a')
    check(0x1f5ef0b, 'jne', '0x1f61999')
    check(0x1f5ef1e, 'lea', 'rdi, [rsp + 0x1a0]')
    check(0x1f5ef29, 'call', hex(TUPLE))
    check(0x1f5ef2e, 'cmp', 'byte ptr [rsp + 0x1a0], 0')
    check(0x1f5ef36, 'jne', '0x1f606b3')
    check(0x1f5ef3c, 'movsd', 'xmm0, qword ptr [rsp + 0x1a8]')
    check(0x1f5ef45, 'movsd', 'qword ptr [rsp + 0x728], xmm0')
    check(0x1f5ef4e, 'mov', 'eax, 1')
    check(0x1f5ef53, 'mov', 'qword ptr [rsp + 0x188], rax')
    check(0x1f5ef5b, 'jmp', '0x1f5e5d7')
    check(0x1f60dbf, 'test', 'byte ptr [rsp + 0x188], 1')
    check(0x1f60dc7, 'je', '0x1f61dcd')
    check(0x1f6219e, 'movsd', 'xmm0, qword ptr [rsp + 0x728]')
    check(0x1f621a7, 'movsd', 'qword ptr [rsp + 0xc98], xmm0')
    ref(0x1f60eda, 0x5d43af, b'usdc_ntl_scale')
    check(0x1f60ee9, 'mov', 'qword ptr [rsp + 0xec0], 0xe')
    ref(0x1f60f1a, 0x43351a, b'\x11duplicate field `\xc0\x01`\x00')
    check(0x1f60f53, 'call', '0x2e31fb0')
    ref(0x1f61dcd, 0x5d43af, b'usdc_ntl_scale')
    check(0x1f61dd9, 'mov', 'qword ptr [rsp + 0x58], 0xe')
    ref(0x1f61e00, 0x4325c4, b'\x0fmissing field `\xc0\x01`\x00')
    check(0x1f61e15, 'call', '0x2e31fb0')

    # Trace both successful paths to the result pointer saved at entry.
    check(0x1f5e433, 'mov', 'qword ptr [rsp + 0xf8], rdi')
    check(0x1f628e7, 'movsd', 'xmm0, qword ptr [rsp + 0xc8]')
    check(0x1f628f0, 'movsd', 'qword ptr [rsp + 0xc98], xmm0')
    check(0x1f6295e, 'jmp', '0x1f5fbc4')
    check(0x1f62216, 'jmp', '0x1f6045e')
    relas = elf.get_section_by_name('.rela.dyn')
    slot = 0x64df508
    rel, = (r for r in relas.iter_relocations() if r['r_offset'] == slot)
    sym = elf.get_section(relas['sh_link']).get_symbol(rel['r_info_sym'])
    require(rel['r_info_type'] == 6 and rel['r_addend'] == 0 and sym.name == 'memcpy', 'GLOB_DAT')
    print(hex(slot), sym.name, rel['r_info_type'])

    def copy(dst, src, length, site, out, origin, count):
        check(dst, 'lea', 'rdi, '+out)
        check(src, 'lea', 'rsi, '+origin)
        check(length, 'mov', 'edx, '+hex(count))
        x = ins[site]
        require(x.bytes[:2] == b'\xff\x15' and site+x.size+x.disp == slot, 'copy')
        print(hex(site), x.bytes.hex(), hex(slot))

    for start, end, callee in [(0x1f5fbc4, 0x1f5fbe2, 0x1d77cf0),
                               (0x1f6045e, 0x1f6047c, 0x1d77b70)]:
        copy(start, start+8, start+16, start+21, '[rsp + 0xeb8]', '[rsp + 0x7b8]', 0x510)
        check(end, 'call', hex(callee))
    # Sequence uses the original at +7b8. Map uses the copy at +eb8.
    copy(0x1f5fbea, 0x1f5fbf2, 0x1f5fbfa, 0x1f5fbff, '[rsp + 0x1a0]', '[rsp + 0x7b8]', 0x510)
    copy(0x1f60484, 0x1f6048c, 0x1f60494, 0x1f60499, '[rsp + 0x1a0]', '[rsp + 0xeb8]', 0x510)
    check(0x1f5fc18, 'jne', '0x1f5fc38')
    check(0x1f5fc3b, 'jne', '0x1f604ee')
    check(0x1f5fc49, 'lea', 'rsi, [rsp + 0x7c8]')
    check(0x1f5fc51, 'jmp', '0x1f60518')
    check(0x1f604b2, 'jne', '0x1f604e9')
    check(0x1f604ec, 'je', '0x1f60508')
    check(0x1f60510, 'lea', 'rsi, [rsp + 0x1b0]')
    check(0x1f60518, 'lea', 'rdi, [rsp + 0x16a8]')
    check(0x1f60520, 'mov', 'edx, 0x500')
    check(0x1f60525, 'call', 'qword ptr [rip + 0x457efdd]')
    require(0x1f6052b+ins[0x1f60525].disp == slot, 'tail copy')
    check(0x1f6052e, 'je', '0x1f60bcd')
    check(0x1f60534, 'mov', 'r14, qword ptr [rsp + 0xf8]')
    copy(0x1f6053c, 0x1f60540, 0x1f60548, 0x1f6054d, '[r14 + 0x10]', '[rsp + 0x16a8]', 0x500)
    check(0x1f60553, 'mov', 'qword ptr [r14], rbx')
    check(0x1f60556, 'mov', 'qword ptr [r14 + 8], r15')
    check(0x1f6055a, 'mov', 'rax, r14')
    field = ins[0x1f621a7].disp - ins[0x1f60466].disp
    seq_field = ins[0x1f628f0].disp - ins[0x1f5fc49].disp + ins[0x1f6053c].disp
    require(field == seq_field == 0x4e0 and 0x10 <= field <= 0x510-8, 'field offset')
    print('scale offsets', hex(field), hex(seq_field))


if __name__ == '__main__':
    main()
