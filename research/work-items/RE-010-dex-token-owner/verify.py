"""Bind #115's transferred 145-byte writer to its actual TokenInfo caller."""
import io
import json
from pathlib import Path
import struct
import sys

from elftools.elf.elffile import ELFFile

ITEMS = Path('research/work-items')
PARENT = ITEMS / 'RE-001-node115-token-info-writers-dual'
sys.path.insert(0, str(ITEMS / 'RE-010-dex-cap-tree'))
from tree import bp, digest, eh_frame_records, read, require, unwind

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
TOKEN, ASSET, DEX = 0x5a28c40, 0x5ab0840, 0x44f7850
KEYS = [b'deployer_trading_fee_share', b'max_n_users_with_positions']
EDGES = [(0x93a33b, 0x57cf860, 0x57d00b0), (0x7d29ba, 0x41c6110, 0x3d517e0)]


def destination(b, a, i):
    return a + i + 4 + struct.unpack_from('<i', b, i)[0]


def verify(folder):
    raw = Path('artifacts/node/115/hl-node').read_bytes()
    require(digest(raw) == SHA, 'node #115')
    print('node #115', SHA)
    elf = ELFFile(io.BytesIO(raw))
    frames = {r['start']: r for r in eh_frame_records(raw)[1]}
    reg = {w['start']: w for w in bp.load_registry(Path.cwd())['windows'] if w['target'] == 'node115'}
    for a, owner in [(TOKEN, 'assets'), (ASSET, 'assets'), (DEX, 'dex-registry')]:
        require(reg[a]['component'] == owner and not reg[a].get('dependency')
                and reg[a]['end'] == frames[a]['end'], 'ownership')
    fields = json.loads((PARENT / 'records.json').read_bytes())['records'][1]
    require(fields['start'] == TOKEN and fields['end'] == TOKEN+1052, 'parent')
    caller = read(elf, TOKEN, 1052, '.text')
    require(caller[719:726] == bytes.fromhex('498b9618010000') and caller[732] == 0xe8
            and destination(caller, TOKEN, 733) == ASSET, 'fee call')
    defs = {}
    for path in sorted((folder / 'tokens').glob('replies.*.rcgu.o')):
        obj = ELFFile(io.BytesIO(path.read_bytes()))
        for sym in obj.get_section_by_name('.symtab').iter_symbols():
            if sym.name and sym['st_size'] and isinstance(sym['st_shndx'], int):
                defs[sym.name] = (obj, obj.get_section(sym['st_shndx']), sym)

    def refs(obj, sec):
        table = obj.get_section_by_name('.rela' + sec.name)
        for r in table.iter_relocations():
            symbol = obj.get_section(table['sh_link']).get_symbol(r['r_info_sym'])
            k = symbol['st_shndx']
            name = symbol.name or obj.get_section(k).name
            yield r['r_offset'], r['r_info_type'], r['r_addend'], name, symbol

    obj, sec, parent = next(item for name, item in defs.items()
                            if 'replies..TokenInfo$u20' in name and item[2]['st_size'] == 1052)
    require(digest(sec.data()) == fields['source_body_sha256'] and
            digest(caller) == fields['target_body_sha256'], 'parent hashes')
    (i, kind, addend, key, _), = [r for r in refs(obj, sec) if r[0] == 733]
    require((kind, addend) == (4, -4) and 'replies5field' in key, 'parent RELA')
    obj, sec, sym = defs[key.removeprefix('.text.')]
    b = sec.data()
    require(sym['st_info']['type'] == 'STT_FUNC' and sym['st_value'] == 0 and
            sym['st_size'] == len(b) == 145, 'field STT_FUNC')
    operands = list(refs(obj, sec))
    require([(i, k, a) for i, k, a, _, _ in operands] ==
            [(33, 2, -4), (55, 4, -4), (80, 4, -4)], 'operand shape')
    _, _, _, key, ref = operands[0]
    if ref['st_shndx'] == 'SHN_UNDEF':
        _, literal, ref = defs[key]
    else:
        literal = obj.get_section(ref['st_shndx'])
    pos = ref['st_value']
    require(literal.data()[pos:pos+26] == KEYS[0] and 'write_str' in operands[1][3]
            and 'write_uint' in operands[2][3], 'compiled key and helpers')
    print('TokenInfo +0x118, call 0x5a28f1c ->', hex(ASSET), sym.name)
    print('Rust', digest(b), b.hex())
    rel = [dict(offset=i, kind=k, addend=a, width=4) for i, k, a, _, _ in operands]
    for j, a in enumerate((ASSET, DEX)):
        f = frames[a]
        require(f['end'] == a+145, 'FDE')
        tgt = read(elf, a, 145, '.text')
        require(digest(tgt) == reg[a]['target_body_sha256'] and
                digest(b) == reg[a]['source']['body_sha256'], 'registered bodies')
        unwind(elf, f, sym.name, obj, sec)
        require(read(elf, EDGES[j][0], 26, '.rodata') == KEYS[j], 'key')
        cmp = bp.compare(b, tgt, rel)
        require(cmp['relocation_qualified'], 'masked bytes')
        placed = bytearray(b)
        for row, d in zip(rel, EDGES[j], strict=True):
            i = row['offset']
            require(destination(tgt, a, i) == d, 'binding')
            struct.pack_into('<i', placed, i, d-a-i-4)
        require(placed == tgt, 'placement')
        print(hex(a), hex(f['end']), hex(f['fde']), KEYS[j].decode(), cmp['raw_equal_bytes'],
              'raw', cmp['non_relocation_bytes'], 'fixed', *map(hex, EDGES[j]))
        for row, wrong in zip(rel, EDGES[1-j], strict=True):
            bad = bytearray(placed)
            i = row['offset']
            struct.pack_into('<i', bad, i, wrong-a-i-4)
            require(bad != tgt and bp.compare(bad, tgt, rel)['relocation_qualified'], 'cross-binding')
        require(not bp.compare(bytes([b[0]^1])+b[1:], tgt, rel)['relocation_qualified'], 'entry')
    print('two entry controls and six cross-bindings distinguished')


if __name__ == '__main__':
    verify(Path(sys.argv[1]))
