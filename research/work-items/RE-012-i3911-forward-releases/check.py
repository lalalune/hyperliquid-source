"""Verify the #115 forwarder constructor and its release chain in a single build."""
import argparse
import io
import json
from pathlib import Path
import runpy
import struct

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ITEMS = Path('research/work-items')
ctor = runpy.run_path(str(ITEMS/'RE-012-i3911-forward-start/check.py'))
cap = runpy.run_path(str(ITEMS/'RE-012-i3911-forward-capture/check.py'))
v, require, base = cap['v'], cap['require'], cap['base']
uw = cap['unwind']
START, DROP, RX, TX = ctor['START'], ctor['DROP'], cap['receiver'], 0x5a3a4a0
LINKS, OUT, IN = cap['links'], cap['pair'], ctor['INPUT']
ARC, GUARD, PLAIN = 0x5a442b0, 0x5a47090, 0x5a3a1e0
PANIC, METER, RESUME, POP = cap['panic'], cap['meter'], cap['resume'], cap['pop']
DESTROY, TASK, CHANNEL = 0x64df4a0, 0x5a4c620, cap['task_arc']
cap['got'].update({DESTROY: 0x635de30, 0x64e71d8: 0x5a8ddf0})
cap['markers'].update({OUT: 'probe..Output$', DESTROY: '_rjem_sdallocx',
                       0x64e71d8: '9drop_slow', 0x581c6c0: '5close17h'})
cap['edges'].update({
    IN: [RX, METER, METER, RESUME],
    TX: [0x581c500, CHANNEL, CHANNEL, RESUME, PANIC],
    ARC: [POP, TASK, DESTROY, RESUME, PANIC],
    GUARD: [POP, POP, TASK, 0x64e02e8],
    PLAIN: [0x581c6c0, 0x64e71d8, METER, 0x64e71d8, METER, RESUME, PANIC],
})


def bind(va, raw, native, refs, frames, aliases):
    if va != ARC:
        return cap['bind'](va, raw, native, refs, frames, aliases)
    # ArcInner loads sdallocx once into r14 and calls it in the block loop.
    score = v.bp.compare(raw, native, refs)
    require(score['relocation_qualified'], 'ArcInner instruction')
    for ref, dest in zip(refs, cap['edges'][ARC], strict=True):
        x, sym = ref['offset'], ref['symbol']
        load = dest == DESTROY
        require((ref['kind'], ref['addend']) == (9 if dest in cap['got'] else 4, -4)
                and raw[x:x+4] == bytes(4), 'ArcInner RELA')
        prefix = b'\x4c\x8b\x35' if load else b'\xff\x15' if dest == PANIC else b'\xe8'
        require(native[x-len(prefix):x] == prefix, 'ArcInner instruction boundary')
        require(va+x+4+struct.unpack_from('<i', native, x)[0] == dest, 'ArcInner destination')
        require(cap['markers'][dest] in sym and aliases.setdefault(dest, sym) == sym, 'ArcInner symbol')
        require(cap['got'].get(dest, dest) in frames or dest == RESUME, 'callee')
        ref.update(destination=dest, instruction=va+x-len(prefix), operation='mov' if load else 'call')
    return score


def guard_unwind(elf, sym):
    rel = elf.get_section_by_name('.rela.eh_frame')
    syms = elf.get_section(rel['sh_link'])
    link, = [r for r in rel.iter_relocations()
             if syms.get_symbol(r['r_info_sym'])['st_shndx'] == sym['st_shndx']]
    require((link['r_info_type'], link['r_addend']) == (2, 0), 'guard PC')
    fde = uw['frame_record'](elf.get_section_by_name('.eh_frame').data(), link['r_offset']-8)
    require(struct.unpack_from('<IB', fde, 12) == (sym['st_size'], 0), 'guard extent')
    return dict(fde_hex=fde.hex())


def extract(path):
    root = ctor['extract'](path)
    # Traverse references from the actual constructor. The two 222-byte
    # releases have the same unrelocated bytes and different destinations.
    sections = {}
    for p in path.glob('probe.probe.*.rcgu.o'):
        obj = v.Object(p)
        for n, sec, pos, size, kind in obj.symbols:
            if sec and kind == 2 and not pos:
                sections.setdefault(sec, []).append((obj, n, size, p))
    rows = {START: root}
    pending = [START]
    while pending:
        parent = pending.pop()
        order = ctor['ORDER'] if parent == START else cap['edges'][parent]
        for r, dest in zip(rows[parent]['relocations'], order, strict=True):
            if dest not in cap['edges']:
                continue
            if dest in rows:
                require(r['symbol'] == rows[dest]['section'], 'conflicting parent')
                continue
            sec = r['symbol']
            (obj, n, size, p), = sections[sec]
            require(size == len(obj.data[sec]) and sec == '.text.'+n, 'full function')
            elf = ELFFile(io.BytesIO(p.read_bytes()))
            sym, = elf.get_section_by_name('.symtab').get_symbol_by_name(n)
            get = guard_unwind if dest == GUARD else uw['object_unwind']
            refs = [dict(offset=x, kind=k, addend=a, symbol=s[0]) for x,k,a,s in obj.rela(sec)]
            rows[dest] = dict(section=sec, size=size, body=obj.data[sec].hex(),
                              relocations=refs, unwind=get(elf, sym))
            pending.append(dest)
    require(set(rows) == set(cap['edges']) | {START}, 'incomplete graph')
    (obj, name, size, _), = sections[root['pointers'][1]['symbol']]
    sec = '.text.' + name
    calls = [(x, s[0]) for x, k, a, s in obj.rela(sec) if k == 4]
    require(size == len(obj.data[sec]) == 2662 and sum('4push17h' in n for _,n in calls) == 2
            and not any('3pop17h' in n for _,n in calls), 'worker boundary')
    return rows, dict(size=size, symbol=name, body=obj.data[sec].hex(), plt32=calls), cap['diagnostics'](path)


def compare(path):
    im = v.load_image()
    require(cap['sha'](im.blob) == v.TARGET_SHA256, 'digest')
    elf = ELFFile(io.BytesIO(im.blob))
    frames = {r['start']: r for r in base['eh_frame_records'](im.blob, base['sections'](im.blob))[1]}
    rel = im.relative()
    uw['check_unwind_slots'](elf, im.blob, rel)
    got = {**cap['got'], **ctor['GOT']}
    require(all(rel[k] == x for k,x in got.items()), 'slot')
    rows, loop, diagnostics = extract(path/'first')
    require((rows, loop, diagnostics) == extract(path/'second'), 'second build')
    prior = json.loads((ITEMS/'RE-012-i3911-forward-start/records.json').read_text(encoding="utf-8"))['records'][0]
    require(prior['body'] == rows[START]['body'], 'different constructor')
    require(rows[OUT]['body'] == rows[PLAIN]['body'], 'expected twin bytes')
    aliases = {dest: r['symbol'] for r, dest in zip(rows[START]['relocations'], ctor['ORDER'], strict=True)}
    # Bind Plain before testing the alternative on the same bytes.
    bind(PLAIN, bytes.fromhex(rows[PLAIN]['body']), v.read(im, PLAIN, rows[PLAIN]['size']),
         rows[PLAIN]['relocations'], frames, aliases)
    # The unplaced twin would pass a body-only check. Its close and
    # channel-release symbols must fail against the other sender.
    try:
        bind(PLAIN, bytes.fromhex(rows[OUT]['body']), v.read(im, PLAIN, rows[PLAIN]['size']),
             [r.copy() for r in rows[OUT]['relocations']], frames, aliases.copy())
    except ValueError as error:
        require('inconsistent compiler symbol' in str(error), 'unexpected twin rejection')
    else:
        raise ValueError('accepted swapped Output')
    print('rejected Output RELAs on Plain')
    for va, row in rows.items():
        f = frames[va]
        raw = bytes.fromhex(row['body'])
        native = v.read(im, va, f['end']-va)
        require(len(raw) == len(native), 'extent')
        obj = bytes.fromhex(row['unwind']['fde_hex'])
        target = uw['frame_record'](im.blob, f['fde'])
        if va == START:
            score = ctor['bind'](row, native)
            require(native.hex() == prior['target_hex'] and obj[12:17] == target[12:17]
                    and obj[21:] == target[21:]+bytes(4), 'constructor CFI')
            require(v.read(im, f['lsda'], 84).hex() == row['unwind']['lsda_hex'], 'constructor LSDA')
        else:
            score = bind(va, raw, native, row['relocations'], frames, aliases)
            if va == GUARD:
                require(f['lsda'] is None and obj[:4] == target[:4] and obj[12:] == target[12:], 'guard CFI')
            else:
                uw['check_unwind'](im.blob, elf, f, row['unwind'])
            for i in range(len(raw)):
                damaged = bytearray(native)
                damaged[i] ^= 1
                try:
                    bind(va, raw, damaged, row['relocations'], frames, aliases.copy())
                except ValueError:
                    continue
                raise ValueError(f'accepted flip {va:#x}+{i}')
        row.update(comparison=score, frame=f, target_hex=native.hex(), target_fde_hex=target.hex())
        print(hex(va), len(raw), 'raw', score['raw_equal_bytes'], 'outside RELA',
              score['equal_non_relocation_bytes'], '/', score['non_relocation_bytes'],
              'fields', len(row['relocations']), 'LSDA', len(row['unwind'].get('lsda_hex',''))//2)
    require(len(set(aliases.values())) == len(aliases), 'ambiguous symbol')
    print('worker', loop['size'], 'target', frames[ctor['CALL']]['end']-ctor['CALL'],
          'import diagnostics', sum(diagnostics.values()))
    return dict(target_sha256=v.TARGET_SHA256, got=got, functions=rows, worker=loop, diagnostics=diagnostics)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('work', type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    print('node115', v.TARGET_SHA256)
    data = json.dumps(compare(args.work), indent=2, sort_keys=True)+'\n'
    record = HERE/'records.json'
    if args.write:
        record.write_text(data, encoding="utf-8")
    require(record.read_text(encoding="utf-8") == data, 'records')
