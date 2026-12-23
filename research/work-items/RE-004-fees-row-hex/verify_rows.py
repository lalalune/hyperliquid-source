"""RE-004 #3913. Compare four complete node #115 user_states row writers."""
import hashlib
import json
from pathlib import Path
import runpy
import struct
import sys

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
WORK = ROOT / 'work/fees-row-hex'


def packet(slug):
    return runpy.run_path(str(HERE.parent / ('RE-004-fees-' + slug) / 'census.py'))


old = packet('user-row')
prior = packet('rate-tuple')
lib = packet('rate-array-rmp')
fields = packet('user-parent')['fields']
target = prior['target']
HEX = 0x64e4d08
# Outer writer, key load, source displacement, call, collection, owned and borrowed rows.
PATHS = [
    (0x28b7cf0, 0x28b7de6, 0xb0, 0x28b7e11, 0x220fe90, 0x28b6790, 0x28b6ee0),
    (0x3c13960, 0x3c144c5, 0x888, 0x3c144f2, 0x4196d10, 0x3c1c2d0, 0x3c1bd60),
]
# Order within each pair is owned, borrowed. Repeated destinations are checked too.
EDGES = {
    'PartialEq/32': (0x2e39a10, 0x2e39a10, 0x3d241f0, 0x3d241f0),
    'PartialEq/56': (0x2e3ba60, 0x2e3ba60, 0x3d24540, 0x3d24540),
    'write_map_len': (0x25e7540, 0x25e7670, 0x3d4f9a0, 0x3d4f6d0),
    'write_array_len': (0x25e7c10, 0x25e7940, 0x3d50540, 0x3d50270),
    'write_str': (0x25e8bf0, 0x25e8750, 0x41c6610, 0x41c6110),
    'DayParent': (0x28b7fa0, 0x28b84f0, 0x3c1d2e0, 0x3c1dc70),
    'collect_seq/32': (0x223aae0, 0x2220500, 0x414ca90, 0x4179a20),
    'collect_seq/56': (0x2201690, 0x221b800, 0x415da30, 0x416a080),
    'collect_str': (0x227e4a0, 0x227e840, 0x41b0be0, 0x41b0960),
    'do_reserve_and_handle': (0x231e050, None, 0x43bd910, None),
    'drop_in_place/32': (0x26b6c70, 0x26b6c70, 0x4536880, 0x4536880),
    'drop_in_place/56': (0x26a89b0, 0x26a89b0, 0x452c310, 0x452c310),
    'to_hex_raw': (HEX,) * 4,
    'panic_in_cleanup': (0x64df4c0,) * 4,
    '_Unwind_Resume': (0x63f0a50,) * 4,
}
KEYS = [(0x5fe8db, 0x5ff05c, 0x5feb5d, 0x5fe81d, 0x5ff066),
        (0x7b9b44, 0x7bb502, 0x7b9b4f, 0x7b9af7, 0x7bb503)]


def hashes(body, dst):
    return dict(source_body_sha256=hashlib.sha256(body).hexdigest(),
                target_body_sha256=hashlib.sha256(dst).hexdigest())


def objects(run):
    defs = {}
    for path in sorted((WORK / run).glob('user.user.*.rcgu.o')):
        elf = ELFFile(path.open('rb'))
        for sym in elf.get_section_by_name('.symtab').iter_symbols():
            if sym['st_info']['type'] == 'STT_FUNC' and sym['st_size']:
                assert sym.name not in defs
                defs[sym.name] = elf, sym, elf.get_section(sym['st_shndx'])
    rows = {}
    for name, obj in defs.items():
        if '6FeeRow' not in name or '9serializeQ' not in name or '9rmp_serde' not in name:
            continue
        borrowed = '10SerializerQI' in name
        assert borrowed not in rows and (borrowed or '10SerializerI' in name)
        rows[borrowed] = obj
    assert len(rows) == 2
    return rows, defs


def bind(obj, defs, index, seq, img, fs):
    refs = [i for i in seq if i.mnemonic == 'call' or 'rip' in i.op_str]
    rels, literals = [], ''
    for r, ins in zip(fields(obj), refs, strict=True):
        kind, name = r['kind'], r['symbol']
        off = ins.address - seq[0].address
        assert off + ins.size == r['offset'] + 4
        if kind == 2:
            role = r['literal']
            assert ins.mnemonic == 'lea' and role in 'rFmlT' and len(role) == 1
            dest = KEYS[index // 2][len(literals)]
            assert img.read(dest, 1) == role.encode()
            literals += role
        else:
            stem, = {k.split('/')[0] for k in EDGES if k.split('/')[0] in name}
            role = stem
            if stem in ('collect_seq', 'PartialEq', 'drop_in_place'):
                stride, = [n for t, n in [('Ayj3_', 32), ('Ayj6_', 56)] if t in name]
                role += '/' + str(stride)
            dest = EDGES[role][index]
            assert ins.mnemonic == 'call' and dest is not None
            assert kind == (9 if role in ('to_hex_raw', 'panic_in_cleanup') else 4)
            if kind == 4 and role != '_Unwind_Resume':
                callee = fs.range_of(dest)
                assert callee['start'] == dest
                r.update(target_size=callee['end'] - dest, object_size=defs[name][1]['st_size'])
        if kind == 4:
            assert ins.bytes[0] == 0xe8 and ins.operands[0].imm == dest
        else:
            assert 'rip' in ins.op_str and ins.address + ins.size + ins.disp == dest
        r.update(label=role, symbol_va=dest)
        rels.append(r)
    assert literals == ('rFmlT' if index % 2 else '')
    assert len(rels) == 31 and sum(r['symbol_va'] == HEX for r in rels) == 1
    return rels


def branches(va, seq, placed, index):
    cs = Cs(CS_ARCH_X86, CS_MODE_64)
    cs.detail = True
    rebuilt = {i.address: i for i in cs.disasm(placed, va)}
    assert list(rebuilt) == [i.address for i in seq]
    by_pc = {i.address: i for i in seq}
    out = []
    for i, cmp in enumerate(seq):
        if cmp.bytes == rebuilt[cmp.address].bytes or cmp.mnemonic != 'cmp':
            continue
        jump = seq[i + 1]
        alt, other = rebuilt[cmp.address], rebuilt[jump.address]
        assert cmp.bytes[:-1] == alt.bytes[:-1] and cmp.bytes[-1] == 0 and alt.bytes[-1] == 1
        assert cmp.op_str == f"byte ptr [r14 + {('0xb' if index % 2 else '0x1b')}], 0"
        assert jump.mnemonic == 'je' and other.mnemonic == 'jne'
        assert jump.operands[0].imm == other.operands[0].imm
        different = [b for b in range(256) if (b == cmp.bytes[-1]) != (b != alt.bytes[-1])]
        assert different == list(range(2, 256))
        # Stop at an arithmetic flag overwrite or the first call (ABI assumption).
        stops = []
        for pc in [jump.address + jump.size, jump.operands[0].imm]:
            while by_pc[pc].mnemonic in ('mov', 'lea', 'movaps', 'movups', 'xorps'):
                pc += by_pc[pc].size
            assert by_pc[pc].mnemonic in ('cmp', 'xor', 'call')
            stops.append([pc, by_pc[pc].mnemonic])
        key = 'rm'[len(out)]
        if index % 2:
            lea = seq[i+2]
            assert lea.mnemonic == 'lea' and lea.address + lea.size + lea.disp == KEYS[index//2]['rFmlT'.index(key)]
        else:
            block = [j for j in seq if jump.address < j.address < jump.operands[0].imm]
            assert [j.operands[1].imm for j in block if j.mnemonic == 'mov' and
                    j.op_str.startswith('byte ptr')] == [0xa1, ord(key)]
        out.append(dict(key=key, pc=cmp.address, target=(cmp.bytes+jump.bytes).hex(),
                        candidate=(alt.bytes+other.bytes).hex(), skip=jump.operands[0].imm,
                        stops=stops, divergent_byte_range=[2, 255]))
    assert len(out) == 1 + index // 2
    return out


def compare(run, img, fs):
    rows, defs = objects(run)
    result = []
    for group, (outer, key, offset, site, root, own, ref) in enumerate(PATHS):
        caller = {i.address: i for i in prior['instructions'](img, fs, outer)}
        assert caller[key].mnemonic == 'lea' and caller[key].size == 7
        assert img.read(key + 7 + caller[key].disp, 11) == b'user_states'
        assert caller[key+7].op_str == 'edx, 0xb'
        assert caller[key+15].operands[0].imm == EDGES['write_str'][2*group+1]
        assert caller[key+30].op_str == f'rdx, [r15 + {hex(offset)}]'
        assert caller[site].mnemonic == 'call' and caller[site].operands[0].imm == root
        calls = prior['instructions'](img, fs, root)
        for borrowed, va in enumerate((own, ref)):
            ix = group*2 + borrowed
            obj = rows[borrowed]
            elf, sym, sec = obj
            body = sec.data()
            frame = fs.range_of(va)
            n = len(body)
            assert va == frame['start'] and n == frame['end'] - va == [1872, 1381][borrowed]
            dst = img.read(va, n)
            seq = prior['instructions'](img, fs, va)
            row_pc, = [i.address for i in calls if i.mnemonic == 'call' and
                       i.bytes[0] == 0xe8 and i.operands[0].imm == va]
            rels = bind(obj, defs, ix, seq, img, fs)
            placed = lib['place'](va, body, rels)
            stats = lib['byte_progress'].compare(body, dst, rels)
            assert not stats['relocation_qualified']
            diff = [i for i in range(n) if dst[i] != placed[i]]
            assert diff == ([273, 274, 497, 498] if borrowed else [266, 267, 546, 547])[:2+2*group]
            guards = branches(va, seq, placed, ix)
            assert [g['pc'] - va + 4 for g in guards] == diff[::2]
            u = prior['unwind'](elf, sym, frame, img, True)
            assert u['object_fde'][42:] == u['target_fde'][42:]
            assert len(bytes.fromhex(u['table'])) == [80, 84][borrowed]
            result.append(dict(**hashes(body, dst), frame=frame, symbol=sym.name, source_hex=body.hex(), target_hex=dst.hex(),
                               outer=outer, site=site, context=img.read(key, site+5-key).hex(),
                               parent=root, row_pc=row_pc, relocations=rels, result=stats,
                               mismatches=diff, guards=guards, unwind=u))
    return result


def support(records, run, img, fs, dyn):
    """All equal-size internal callees by VA. Keep secondary data bindings separate."""
    _, defs = objects(run)
    seen = {}
    output = []
    for ix, row in enumerate(records):
        group = ix // 2
        marker = [0x25eab50, 0x3d52310][group]
        reserve = [0x231e050, 0x43bd910][group]
        grow = [0x231dc90, 0x43bd550][group]
        vtable, text, location, panic = [(0x642c1f8, 0x5e90ce, 0x642c240, 0x642c228),
                                         (0x64820f8, 0x7c66c0, 0x6482260, 0x6482128)][group]
        for r in row['relocations']:
            if 'object_size' not in r or r['object_size'] != r['target_size']:
                continue
            va, name, role = r['symbol_va'], r['symbol'], r['label']
            if va in seen:
                assert seen[va] == name
                continue
            seen[va] = name
            dests = {
                'write_map_len': [marker] + [reserve]*3,
                'write_array_len': [marker] + [reserve]*3,
                'write_str': [marker, 0x64df508] + [reserve]*6,
                'do_reserve_and_handle': [0x64df498, grow, 0x64df498],
                'drop_in_place/56': [0x2470760, 0x64df4a0],
                'drop_in_place/32': [0x2474d20, 0x64df4a0],
                'collect_str': [vtable, 0x64e1158, EDGES['write_str'][ix], 0x64df4a0, text,
                                location, panic, 0x64df6a0, 0x64df4a0, 0x63f0a50],
            }[role]
            elf, sym, sec = defs[name]
            table = elf.get_section_by_name('.symtab')
            body = sec.data()
            assert sym['st_value'] == 0 and len(body) == r['object_size']
            dst = img.read(va, len(body))
            rels = []
            for f, d in zip(elf.get_section_by_name('.rela'+sec.name).iter_relocations(), dests, strict=True):
                ref = table.get_symbol(f['r_info_sym'])
                o, k = f['r_offset'], f['r_info_type']
                assert f['r_addend'] == -4 and body[o:o+4] == bytes(4)
                rec = dict(offset=o, kind=k, width=4, addend=-4, symbol=ref.name, symbol_va=d)
                if k == 9:
                    rec['dynamic'] = dyn[d]
                elif k == 2:
                    assert role == 'collect_str' and d in (vtable, text, location, panic)
                    rec['target_preview'] = img.read(d, 16).hex()
                else:
                    assert k == 4 and (d == 0x63f0a50 or fs.range_of(d)['start'] == d)
                rels.append(rec)
            assert lib['place'](va, body, rels) == dst
            stats = lib['byte_progress'].compare(body, dst, rels)
            assert stats['relocation_qualified']
            frame = fs.range_of(va)
            output.append(dict(**hashes(body, dst), frame=frame, symbol=name, role=role, source_hex=body.hex(),
                               target_hex=dst.hex(), result=stats, relocations=rels,
                               unwind=prior['unwind'](elf, sym, frame, img, True)))
    assert len(output) == 13
    return output


def config_copy(img, root):
    # In the allocation path the original flag is the high byte of the word at +10.
    data = img.read(root+0x71, 0x95-0x71)
    assert data == bytes.fromhex('410fb754240a 410fb64c240c c1e110 09d1 410fb7542408 '
                                 '81e10101ff00 48c1e110 4809d1')
    assert img.read(root+0xb1, 8) == bytes.fromhex('48898c2498000000')
    assert img.read(root+0x292, 8) == bytes.fromhex('488d842480000000')
    for b in range(256):
        packed = (((0xff0000 | (b << 8) | 0xff) & 0xff0101) << 16) | 0xffff
        assert (packed >> 24) & 255 == b & 1
    return data.hex()


def main():
    if not __debug__:
        raise RuntimeError('assertions required')
    blob = (ROOT/target.BINARY).read_bytes()
    print('node #115', target.check_digest(blob))
    img = target.Image(blob)
    fs = target.Fdes(img)
    tools = old['pretty'].image_tools(blob)
    old['references'](blob, tools, fs)
    assert tools[2][HEX] == (8, 0, 0x2eabb50)
    assert fs.range_of(0x2eabb50)['start'] == 0x2eabb50
    assert img.read(0x455d40, 16) == b'0123456789abcdef'
    records = compare('a', img, fs)
    assert records == compare('b', img, fs)
    bad, _ = objects('trim')
    control = []
    for b, obj in bad.items():
        code = obj[2].data()
        rels = list(fields(obj))
        off, = [r['offset'] for r in rels if 'to_hex_raw' in r['symbol']]
        assert len(code) == [1875, 1384][b]
        control.append(dict(borrowed=b, source_hex=code.hex(), fields=rels))
        assert code[off-8:off-2] == bytes.fromhex('41b801000000')
        print('trim control', obj[1]['st_size'], 'bytes, skip_leading_zero=1')
    for row in records:
        va = row['frame']['start']
        assert target.callers(img, fs, va) == [row['parent']]
        body = bytes.fromhex(row['source_hex'])
        dst = bytes.fromhex(row['target_hex'])
        rels = row['relocations']
        placed = lib['place'](va, body, rels)
        off, = [r['offset'] for r in rels if r['symbol_va'] == HEX]
        assert dst[off-5:off-2] == bytes.fromhex('4531c0')
        assert fs.range_of(va+1)['start'] == va
        assert all(img.read(va+s, len(body)) != dst for s in (-1, 1))
        for guard in row['guards']:
            o = guard['pc'] - va
            for bit in (8*4, 8*5):
                mutant = bytearray(placed)
                mutant[o + bit//8] ^= 1 << (bit%8)
                try:
                    branches(va, prior['instructions'](img, fs, va), mutant, records.index(row))
                except AssertionError:
                    continue
                raise AssertionError('accepted a one-sided branch change')
        for j, r in enumerate(rels):
            altered = rels.copy()
            altered[j] = dict(r, symbol_va=r['symbol_va']+1)
            assert lib['place'](va, body, altered) != placed
        print(hex(va), 'via', hex(row['row_pc']), 'raw', row['result']['raw_equal_bytes'],
              '/', len(dst), 'fields', len(rels), 'residual', row['mismatches'])
    print('4 complete comparisons, 0 qualified. Six guard pairs agree on 0/1 and diverge on 2..255.')
    copies = [config_copy(img, path[4]) for path in PATHS]
    helpers = support(records, 'a', img, fs, tools[2])
    assert helpers == support(records, 'b', img, fs, tools[2])
    print('same-size helper VAs', len(helpers), 'distinct source symbols', len({h['symbol'] for h in helpers}))
    doc = dict(target_sha256=target.SHA256, records=records, controls=control,
               config_copies=copies, helpers=helpers)
    data = (json.dumps(doc, indent=2) + '\n').encode()
    path = HERE / 'comparison.json'
    if sys.argv[1:] == ['--write']:
        path.write_bytes(data)
    assert path.read_bytes() == data
    print('comparison.json', hashlib.sha256(data).hexdigest())


if __name__ == '__main__':
    main()
