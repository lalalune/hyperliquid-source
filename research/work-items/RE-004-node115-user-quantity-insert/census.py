"""Static RE-004 #3908 comparison. Run at repository root."""
import argparse
import io
import json
from pathlib import Path
import runpy
import struct

import capstone as cs
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
PACKETS = Path('research/work-items')
lead = runpy.run_path(str(PACKETS / 'RE-004-node115-user-quantity-credit/compare.py'))
lib = runpy.run_path(str(PACKETS / 'RE-004-node115-perp-twap-trigger/census.py'))
check, sha, ref = (lib[k] for k in ('check', 'sha', 'ref'))
VA, END, DIGEST = (lead[k] for k in ('START', 'END', 'DIGEST'))
ROLES = lead['ROLES']


def read_pass(folder):
    objects = [ELFFile(io.BytesIO(p.read_bytes())) for p in sorted(folder.glob('main.probe*.o'))]
    (obj, sec), = [(o, s) for o in objects for s in o.iter_sections()
                   if s.name.startswith('.text.') and '6credit17h' in s.name]
    sym, = obj.get_section_by_name('.symtab').get_symbol_by_name(sec.name[6:])
    check(sym['st_value'] == 0 and sym['st_size'] == sec.data_size
          and sym['st_info']['type'] == 'STT_FUNC'
          and obj.get_section(sym['st_shndx']).name == sec.name, 'STT_FUNC')
    return objects, obj, sec


def frame(im, obj, section):
    f, = [r for r in lib['eh_frame_records'](im.blob, im.sections)[1] if r['start'] == VA]
    check(f['lsda'] is None and f['end'] == END, 'target unwind')
    syms = obj.get_section_by_name('.symtab')
    rel, = [r for r in obj.get_section_by_name('.rela.eh_frame').iter_relocations()
            if obj.get_section(syms.get_symbol(r['r_info_sym'])['st_shndx']).name == section]
    check((rel['r_info_type'], rel['r_addend']) == (2, 0), 'FDE PC32')
    eh = obj.get_section_by_name('.eh_frame').data()
    at = rel['r_offset'] - 8
    cie = at + 4 - struct.unpack_from('<I', eh, at+4)[0]
    common = eh[cie:cie+24]
    check(common == ref.blob_at(im, f['cie'], 24) and common[9:12] == b'zR\0', 'CIE')
    src = eh[at:at+4+struct.unpack_from('<I', eh, at)[0]]
    size = 4 + int.from_bytes(ref.blob_at(im, f['fde'], 4), 'little')
    dst = ref.blob_at(im, f['fde'], size)
    check(src[12:].rstrip(b'\0') == dst[12:].rstrip(b'\0')
          and int.from_bytes(src[12:16], 'little') == END-VA, 'CFI')
    return dict(**f, common=common.hex(), source_frame=src.hex(), target_frame=dst.hex())


def resolve(objects, obj, sym):
    if sym['st_shndx'] == 'SHN_UNDEF':
        (obj, sym), = [(o, s) for o in objects
                       for s in o.get_section_by_name('.symtab').get_symbol_by_name(sym.name) or []
                       if isinstance(s['st_shndx'], int)]
    check(sym['st_value'] == 0, 'symbol offset')
    return obj, obj.get_section(sym['st_shndx'])


def helper(im, objects, obj, sym, dest):
    obj, sec = resolve(objects, obj, sym)
    adapter = None
    if len(sec.data()) == 5 and sec.data()[0] == 0xe9:
        (off, (kind, add, sym)), = lib['references'](obj, sec.name[6:]).items()
        check((off, kind, add) == (1, 4, -4), 'adapter')
        adapter = sec.data().hex()
        obj, sec = resolve(objects, obj, sym)
    body = sec.data()
    lo, hi = im.exact_fde(dest)
    target = ref.blob_at(im, lo, hi-lo)
    result = dict(name=sec.name, adapter=adapter, source_size=len(body),
                  target_size=len(target), source_sha256=sha(body), target_sha256=sha(target))
    if len(body) == len(target):
        fields = [dict(offset=o, width=4, kind=k, addend=a)
                  for o, (k, a, _) in lib['references'](obj, sec.name[6:]).items()]
        stats = lib['compare'](body, target, fields)
        result.update(fields=fields, raw=stats['raw_equal_bytes'],
                      residual=stats['non_relocation_difference_offsets'])
    return result


def place(body, edges):
    placed = bytearray(body)
    for e in edges:
        struct.pack_into('<i', placed, e['offset'], e['destination'] - VA - e['offset'] - 4)
    return bytes(placed)


def analyze(folder, im, target):
    objects, obj, sec = read_pass(folder)
    body = sec.data()
    check(len(body) == END-VA, 'extent')
    a, b = lib['decode'](target, VA), lib['decode'](body, 0)
    starts = {i.address for i in b}
    check([i.address-VA for i in a] == [i.address for i in b], 'instruction boundaries')
    refs = lib['references'](obj, sec.name[6:])
    masks, edges = [], []
    for i in b:
        if i.group(cs.CS_GRP_JUMP):
            check(i.operands[0].imm in starts, 'branch')
        if i.mnemonic == 'call' and i.operands[0].type == cs.x86.X86_OP_IMM:
            off = i.address + i.imm_offset
            check(i.imm_size == 4, 'direct')
        elif any(op.type == cs.x86.X86_OP_MEM and op.mem.base == cs.x86.X86_REG_RIP
                 for op in i.operands):
            off = i.address + i.disp_offset
            check(i.modrm & 0xc7 == 5 and i.disp_size == 4, 'RIP disp32')
        else:
            continue
        check(off+4 == i.address+i.size and body[off:off+4] == bytes(4), 'field')
        kind, add, sym = refs.pop(off)
        label = sym.name or obj.get_section(sym['st_shndx']).name
        expected, role, dest = ROLES[len(edges)]
        check(kind == expected and add == (20 if dest == 0x64f01d8 else -4), 'RELA')
        check(VA+off+4+struct.unpack_from('<i', target, off)[0] == dest, 'referent')
        edge = dict(offset=off, site=VA+i.address, destination=dest, symbol=label)
        if kind == 4:
            check(role in label, 'direct role')
            edge['helper'] = helper(im, objects, obj, sym, dest)
        elif kind == 9:
            check(role in label and lead['GOT'][dest] == im.relative()[dest], 'slot')
            edge['resolved'] = im.relative()[dest]
        else:
            _, data_sec = resolve(objects, obj, sym)
            data = data_sec.data()
            edge['data'] = data.hex()
            edge['section'] = data_sec.name
            if dest == 0x7c624d:
                check(data == b'Out of bounds access', 'message')
            elif dest in (0x64f01c0, 0x64f01d8):
                check(role in label and len(data) == 32 and data[24] == 3, 'LazyLock')
            elif dest == 0x63fe250:
                check(len(data) == 40 and data[8:24] == ref.blob_at(im, dest+8, 16), 'vtable')
            else:
                check(len(data) == 24, 'Location')
                edge['location'] = list(struct.unpack_from('<QII', data, 8))
                if dest == 0x63fe278:
                    check(edge['location'][1:] == [219, 20], 'Once location')
        masks.append(dict(offset=off, width=4, kind=kind, addend=add))
        edges.append(edge)
    check(not refs and len(edges) == len(ROLES) and place(body, edges) == target, 'placement')
    stats = lib['compare'](body, target, masks)
    check(stats['relocation_qualified'] and stats['raw_equal_bytes'] == 618, 'comparison')
    return body, dict(start=VA, end=END, offset=0, component='assets', dependency=None,
                      symbol='User quantity credit with admission on vacant entry and saturating addition',
                      body_sha256=sha(body), target_body_sha256=sha(target), **stats,
                      instructions=len(b), relocations=masks, edges=edges, unwind=frame(im, obj, sec.name))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('build', type=Path)
    parser.add_argument('--save', action='store_true')
    args = parser.parse_args()
    check(__debug__, 'assertions required')
    im = lead['x'].load_image(expected=DIGEST)
    info, rows = lead['target'](im)
    target = b''.join(r.data for r in rows)
    body, win = analyze(args.build / 'a', im, target)
    check((body, win) == analyze(args.build / 'b', im, target), 'repeat')
    control = read_pass(args.build / 'control')[2].data()
    check(len(control) != len(body), 'control extent')
    for pos in range(len(body)):
        damaged = bytearray(target)
        damaged[pos] ^= 1
        check(place(body, win['edges']) != damaged, 'corruption')
    for idx in range(len(ROLES)):
        bad = win['edges'].copy()
        bad[idx] = {**bad[idx], 'destination': bad[idx]['destination']+1}
        check(place(body, bad) != target, 'destination shift')
    doc = dict(target_sha256=DIGEST, windows=[win], windows_total=1, target=target.hex(),
               target_info=info, control=control.hex(), control_size=len(control))
    for name, data in [('census.json', (json.dumps(doc, indent=2, sort_keys=True)+'\n').encode()),
                       ('bodies.bin', body)]:
        if args.save:
            (HERE / name).write_bytes(data)
        else:
            check((HERE / name).read_bytes() == data, name)
        print(name, sha(data))
    print('0x3bfac10 618/682 raw, 17 RELAs, 0 residual. Two builds agree.')
    print('rejected', len(control), 'byte direct variant, 682 bit edits and 17 destination shifts')
    for e in win['edges']:
        if 'helper' in e:
            h = e['helper']
            print(hex(e['destination']), h['source_size'], h['target_size'],
                  'residual', len(h['residual']) if 'residual' in h else 'unaligned')


if __name__ == '__main__':
    main()
