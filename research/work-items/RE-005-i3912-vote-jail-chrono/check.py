"""RE-005 #3912. Follow VoteJail through the date-format and diagnostic data."""
import io
import runpy
import struct
import sys
from functools import lru_cache
from pathlib import Path

from elftools.elf.elffile import ELFFile

C = runpy.run_path('research/work-items/RE-005-i3912-vote-jail-time/census.py')
R, require, compare, digest = [C[k] for k in ('R', 'require', 'compare', 'digest')]
PARENT, STAMP, VISIT, COLD = 0x5793fc0, 0x5743a60, 0x579ddb0, 0x579d220
ITEMS, PARSE, CONVERT = 0x6405668, 0x1620be0, 0x1627e60
VTABLES = {0x64ac2f0: 0x57a6fa0, 0x64adc10: 0x5a2ee90, 0x64ac240: 0x5c4f180,
           0x64b01c0: 0x5c4ef80, 0x64b7cd8: 0x5c4f180}
SLICES = {0x64af220: ['struct variant'], 0x64afae8: ['struct variant CSignerAction::VoteJail with 2 elements'],
          0x64b7db8: ['signer', 'jail_until'], 0x64b7e68: ['field index 0 <= i < 2']}
COLD_FIELDS = [0x64ac2f0, 0x64dfed0, 0x57a6f70, 0x44f07a, 0x4892290,
               0x64df4a0, 0x64df4a0, 0x63f0a50]


def object_file(path):
    return ELFFile(io.BytesIO(path.read_bytes()))


def same_method(address, dest):
    return dest == VTABLES[address]


def check(folder, mode, im, rel):
    fs = C['extract'](folder)
    data, bodies, facts, names = {}, {}, {}, {}
    names[PARENT], = [n for n in fs if 'VariantDeserializer' in n and 'struct_variant' in n]
    C['callers'](fs, names[PARENT], im)

    @lru_cache(None)
    def shared(name):
        candidates = []
        for path in sorted(folder.glob('vote.*.o')):
            raw = path.read_bytes()
            if name.encode()+b'\0' not in raw:
                continue
            elf = ELFFile(io.BytesIO(raw))
            for sym in elf.get_section_by_name('.symtab').get_symbol_by_name(name) or []:
                if sym['st_shndx'] != 'SHN_UNDEF':
                    candidates.append((elf, sym))
        require(len(candidates) == 1, 'shared definition')
        return candidates[0]

    def section(obj, sym):
        if sym['st_shndx'] == 'SHN_UNDEF':
            obj, sym = shared(sym.name)
        return obj, obj.get_section(sym['st_shndx']), sym['st_value'], sym['st_size']

    def body(va, name):
        require(names.setdefault(va, name) == name, 'distinct names for '+hex(va))
        path, b, fields = fs[name]
        masks = [m for m, _ in fields]
        if va in (PARSE, CONVERT) and mode in ('minimal', 'single'):
            if va == PARSE or mode == 'single':
                length = 2938 if mode == 'minimal' else (3992 if va == PARSE else 1627)
                require(len(b) == length != len(im.body(va)), 'negative length')
                return
        t = im.body(va)
        def accepts(candidate):
            return len(b) == len(candidate) and compare(b, candidate, masks)['relocation_qualified']

        require(len(b) == len(t), hex(va)+' FDE length')
        cmp = compare(b, t, masks)
        require(cmp['relocation_qualified'], hex(va)+' fixed bytes')
        if mode == 'alloc' and va not in bodies:
            changed = bytearray(t)
            changed[0] ^= 1
            require(not accepts(changed), 'fixed-byte corruption')
            require(not accepts(t[:-1]) and not accepts(t+b'\0'), 'extent')
        bodies[va] = b
        facts[va] = (len(b), cmp['raw_equal_bytes'], cmp['non_relocation_bytes'], len(masks), digest(b))

    def constant(va, obj, sym):
        src, sec, start, size = section(obj, sym)
        raw = sec.data()[start:start+size] if size else sec.data()[start:]
        table = src.get_section_by_name('.rela'+sec.name)
        if table is None:
            require(raw and raw == im.at(va, len(raw)), 'literal '+hex(va))
            return
        require(start == 0 and len(raw) == sec.data_size, 'structured constant')
        target = im.at(va, len(raw))
        entries = list(table.iter_relocations())
        offsets = [r['r_offset'] for r in entries]
        syms = src.get_section(table['sh_link'])
        for r in entries:
            off = r['r_offset']
            require(r['r_info_type'] == 1 and not r['r_addend'] and raw[off:off+8] == bytes(8),
                    'R_X86_64_64')
            pointed = rel[va+off]
            item = syms.get_symbol(r['r_info_sym'])
            if va in VTABLES:
                require(offsets == [24] and len(raw) == 32 and same_method(va, pointed), 'method slot')
                body(pointed, item.name)
                continue
            _, literal, pos, _ = section(src, item)
            if va == 0x64b0240:
                require(offsets == [0] and len(raw) == 24, 'source location')
                n, line, col = struct.unpack('<QII', raw[8:])
                length, y, x = struct.unpack('<QII', target[8:])
                require((line, col) == (y, x) == (1716, 31) and
                        literal.data()[pos:pos+n].endswith(b'/serde/src/private/de.rs') and
                        im.at(pointed, length).endswith(b'/serde/src/private/de.rs'), 'location path')
            else:
                n, = struct.unpack_from('<Q', raw, off+8)
                text = literal.data()[pos:pos+n]
                require(len(text) == n and im.at(pointed, n) == text, 'pointed text')
                if va == ITEMS:
                    require(text == {56: b'-', 128: b'-', 200: b'T', 272: b':', 344: b':'}[off],
                            'punctuation')
                else:
                    require(offsets == list(range(0, 16*len(SLICES[va]), 16)) and
                            text == SLICES[va][off//16].encode(), 'field or expectation')
        if va == ITEMS:
            require(len(raw) == 432 and offsets == [56, 128, 200, 272, 344], 'item bounds')
            diff = [i for i, (x, y) in enumerate(zip(raw, target)) if x != y]
            expected = [0, 24, 72, 96, 144, 168, 216, 240, 288, 312, 360, 384, 408]
            require(diff == (expected if mode == 'minimal' else []), 'item tags')
            if mode == 'minimal' and va not in data:
                print('minimal differs at', *diff)
        elif va != 0x64b0240:
            require(raw == target, 'object data '+hex(va))
        data[va] = (raw, offsets)

    for va in [PARENT, STAMP, VISIT, COLD]:
        name = names[va]
        path, b, refs = fs[name]
        body(va, name)
        obj = object_file(path)
        expected = COLD_FIELDS if va == COLD else C['FIELDS'][va]
        for (m, (kind, val)), (mask, sym), dest in zip(
                refs, C['operands'](obj, name), expected, strict=True):
            off = m['offset']
            require(mask == m and im.operand(va, off) == dest and b[off:off+4] == bytes(4), 'operand')
            if dest in C['SLOTS']:
                require(m['kind'] == 9 and rel[dest] == C['SLOTS'][dest], 'slot')
                if dest == C['FREE']:
                    require(val == '_rjem_sdallocx', 'release')
                else:
                    body(rel[dest], val)
            elif dest == C['RESUME']:
                require(val == '_Unwind_Resume', 'resume')
            elif dest == COLD:
                # A section relocation names .text.unlikely.<symbol> here.
                require(sym['st_info']['type'] == 'STT_SECTION' and m['addend'] == -4, 'cold section')
                funcs = [s for s in obj.get_section_by_name('.symtab').iter_symbols()
                         if s['st_shndx'] == sym['st_shndx'] and s['st_info']['type'] == 'STT_FUNC']
                func, = funcs
                require(func['st_value'] == 0 and func['st_size'] == 177 and 'visit_byte_buf' in func.name
                        and fs[func.name][0] == path, 'cold visitor')
                body(dest, func.name)
            elif dest in im.ends:
                body(dest, val)
            elif kind == 'table':
                words = struct.unpack('<'+str(len(val))+'i', im.at(dest, 4*len(val)))
                require([dest+w-va for w in words] == val, 'switch')
            elif kind == 'bytes':
                require(im.at(dest, len(val)//2) == bytes.fromhex(val), 'literal')
            else:
                require(m['kind'] == 2, 'PC32')
                base = dest - m['addend'] - 4
                constant(base, obj, sym)
    for a, dst, text in [(0x57a6fa0, 0x457c60, b'a formatted date and time string'),
                         (0x5a2ee90, 0x454c20, b'field identifier')]:
        name = names[a]
        path, _, refs = fs[name]
        (m, _), = refs
        (mask, sym), = C['operands'](object_file(path), name)
        require(mask == m and m['kind'] == 2 and m['addend'] == -4 and
                im.operand(a, m['offset']) == dst, 'method data edge')
        _, block, start, size = section(object_file(path), sym)
        require(block.data()[start:start+len(text)] == text == im.at(dst, len(text)), 'method text')
    require(set(data) == set(VTABLES) | set(SLICES) | {ITEMS, 0x64b0240}, 'data set')
    if mode == 'alloc':
        require(data[0x64ac2f0][0] == data[0x64adc10][0] and
                not same_method(0x64ac2f0, rel[0x64adc10+24]), 'swapped vtable')
        print('Equal vtable bytes, swapped method rejected')
    print(mode, 'parser', len(fs[names[PARSE]][1]), 'conversion', len(fs[names[CONVERT]][1]),
          'items', digest(data[ITEMS][0]), 'qualified FDEs', len(bodies))
    if mode == 'alloc':
        for a, result in sorted(facts.items()):
            print(hex(a), *result)
        for a, (raw, offsets) in sorted(data.items()):
            if a != 0x64b0240:
                print('data', hex(a), len(raw), digest(raw), 'targets', *(hex(rel[a+i]) for i in offsets))
        for a in [VISIT, COLD]:
            C['frame'].unwind(im, fs[names[a]][0], names[a], a)
        print('Totals', *(sum(r[i] for r in facts.values()) for i in range(4)))
    return bodies


if __name__ == '__main__':
    im = R.Image(R.NODE.read_bytes())
    rel = C['dynamic']()
    print('Linux x86-64 node #115', R.SHA)
    require(len(set(Path(d).resolve() for d in sys.argv[1:])) == 5, 'distinct builds')
    results = {}
    for folder, mode in zip(sys.argv[1:], ['alloc', 'repeat', 'minimal', 'std', 'single'], strict=True):
        results[mode] = check(Path(folder), mode, im, rel)
    require(results['alloc'] == results['repeat'], 'repeat')
    require(set(results['alloc']) == set(results['std']) and len(results['std']) == 28, 'coverage')
    require(all(results['alloc'][a] == results['std'][a] for a in results['alloc']), 'std difference')
    print('Repeated build agrees. The std build also has identical body bytes.')
