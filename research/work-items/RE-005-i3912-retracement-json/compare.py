"""Link two retracement writers with both #115 extents hidden."""
import argparse
import copy
import json
from pathlib import Path
import struct
import sys

import capstone
from elftools.elf.elffile import ELFFile
from build import build, HERE, ROOT

sys.path.insert(0, 'research/work-items/RE-005-i3912-spot-deploy-rmp')
import check as spot
from byte_windows_io import replace_windows

R, require = spot.R, spot.require
TARGETS = {0x51a0c40: (615, 13), 0x51a0eb0: (1736, 33)}
# Caller FDE, branch VA, destination. The compact field uses a tail jump.
PATHS = [
    (0x4d89700, 0x4d8bce8, 0x51a1f40),
    (0x51a1f40, 0x51a204b, 0x5209fe0),
    (0x5209fe0, 0x5209ff4, 0x509d5e0),
    (0x509d5e0, 0x509d69a, 0x51a0c40),
    (0x4d81e00, 0x4d843e8, 0x51a1dc0),
    (0x51a1dc0, 0x51a1ec7, 0x5209ac0),
    (0x5209ac0, 0x5209b1a, 0x51a0eb0),
]


def instructions(im, start):
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    cs.detail = True
    return list(cs.disasm(im.body(start), start))


def callers(im):
    for start, site, dest in PATHS:
        ins, = [i for i in instructions(im, start) if i.address == site]
        require(ins.mnemonic == ('jmp' if site in (0x5209ff4, 0x509d69a) else 'call')
                and ins.imm_size == 4 and ins.operands[0].imm == dest, 'caller')
        print(hex(start), hex(site), ins.mnemonic, hex(dest))
    for s in (0x5209fe0, 0x5209ac0):
        require(any(i.mnemonic == 'lea' and 'rip' in i.op_str and
                    im.at(i.address+i.size+i.disp, 11) == b'retracement'
                    for i in instructions(im, s)), 'field key')


def extract(out):
    fs = {}
    for path in sorted((out / R.TRIPLE / 'release/deps').glob('probe-*.o')):
        if path.read_bytes()[:4] == b'\x7fELF':
            for name, body, fields in R.read_object(path)[0]:
                fs[name] = path, body, fields
    names = sorted((n for n in fs if 'probe..Retracement$u20$as' in n),
                   key=lambda n: len(fs[n][1]))
    require(len(names) == 2, 'two symbols')
    return names, fs


def rust_location(obj, name, offset):
    with obj.open('rb') as f:
        elf = ELFFile(f)
        table = elf.get_section_by_name('.symtab')
        section = elf.get_section_by_name('.rela.text.' + name)
        rel, = [r for r in section.iter_relocations() if r['r_offset'] == offset]
        sym = table.get_symbol(rel['r_info_sym'])
        data = elf.get_section(sym['st_shndx'])
        require(sym['st_value'] == 0 and data.data_size == 24, 'Location')
        file_ref, = elf.get_section_by_name('.rela' + data.name).iter_relocations()
        file_sym = table.get_symbol(file_ref['r_info_sym'])
        _, size, line, col = struct.unpack('<QQII', data.data())
        path = elf.get_section(file_sym['st_shndx']).data()
        require(file_ref['r_offset'] == 0 and file_ref['r_info_type'] == 1 and
                file_ref['r_addend'] == 0 and len(path) == size + 1 and path[-1] == 0 and
                path[:size].endswith(b'/serde_json-1.0.154/src/ser.rs'), 'source path')
        return line, col


def forecast(im, fs, names):
    # Sibling rmp writer supplies the strings. Both direct helpers are
    # selected independently by the outer compact JSON entry function.
    keys = {i.address+i.size+i.disp for i in instructions(im, 0x51a1970)
            if i.mnemonic == 'lea' and 'rip' in i.op_str}
    helpers = {i.operands[0].imm for i in instructions(im, 0x509d5e0)
               if i.mnemonic == 'call' and i.imm_size == 4} - TARGETS.keys()
    require(len(helpers) == 2, 'outer helper set')
    # Pick the Location / panic GOT pair from a disjoint pretty writer.
    lea, call = instructions(im, 0x5180740)[-2:]
    require(lea.mnemonic == 'lea' and call.mnemonic == 'call' and
            all('rip' in i.op_str for i in (lea, call)), 'overflow pair')
    loc, slot = (i.address+i.size+i.disp for i in (lea, call))
    rela, = [s for s in im.sections if s['name'] == '.rela.dyn']
    dynamic = list(R.rows(im.at(rela['address'], rela['size'])))
    relative = {a: v for a, k, v in dynamic if k == 8}
    _, length, line, col = struct.unpack('<QQII', im.at(loc, 24))
    require(im.at(relative[loc], length).endswith(b'/serde_json/src/ser.rs')
            and (line, col) == (2022, 9), 'target location')
    panic = relative[slot]
    msg = im.operand(panic, 10)
    require(im.at(msg, 28) == b'attempt to add with overflow', 'panic message')
    sym, = [s for s in im.sections if s['name'] == '.dynsym']
    strings, = [s for s in im.sections if s['name'] == '.dynstr']
    def dynname(index):
        pos, = struct.unpack('<I', im.at(sym['address'] + index*24, 4))
        return im.at(strings['address'] + pos, 16).split(b'\0')[0]
    memcpy, = [a for a, info, v in dynamic if info & 0xffffffff == 6 and
               dynname(info >> 32) == b'memcpy' and v == 0]
    predictions = []
    for n in names:
        obj, body, fields = fs[n]
        links = []
        for f, (kind, value) in fields:
            require(f['width'] == 4 and f['addend'] == -4, 'relocation shape')
            row = dict(f)
            if kind == 'bytes':
                key = bytes.fromhex(value)
                require(f['kind'] == 2 and key in (b'px', b'pct'), 'string')
                a, = [a for a in keys if im.at(a, len(key)) == key]
                row.update(key=key.decode())
            elif kind == 'data':
                require(f['kind'] == 2 and rust_location(obj, n, f['offset']) == (line, col),
                        'object source coordinates')
                a = loc
                row.update(line=line, column=col, target_path_va=relative[loc])
            elif kind == 'symbol' and f['kind'] == 9:
                if value == 'memcpy':
                    a = memcpy
                    row.update(symbol=value)
                else:
                    require(value.endswith('panic_const_add_overflow'), 'panic symbol')
                    a = slot
                    row.update(symbol=value, pointee=panic, message=msg)
            else:
                require(kind == 'symbol' and f['kind'] == 4, 'PLT32')
                _, code, rel = fs[value]
                masks = [u for u, _ in rel]
                a, = [s for s in helpers if len(im.body(s)) == len(code)
                      and R.compare(code, im.body(s), masks)['relocation_qualified']
                      and all(R.refers(im, s, u['offset'], w) is not False for u, w in rel)]
                row.update(symbol=R.short(value), helper_size=len(code),
                           helper_sha256=R.digest(code), nested_masks=masks)
            links.append(dict(row, destination=a))
        predictions.append(links)
    return predictions


def redact(im, fill):
    view = copy.copy(im)
    view.ends = im.ends.copy()
    text, = [s for s in im.sections if s['name'] == '.text']
    buf = bytearray(im.data)
    for s, (size, _) in TARGETS.items():
        require(view.ends.pop(s) == s+size, 'target FDE')
        at = s - text['address'] + text['offset']
        buf[at:at+size] = bytes([fill])*size
    view.data = bytes(buf)
    return view


def link(start, body, fields):
    data = bytearray(body)
    for row in fields:
        off = row['offset']
        require(data[off:off+4] == bytes(4), 'expected zero placeholder')
        struct.pack_into('<i', data, off, row['destination'] + row['addend'] - start - off)
    return bytes(data)


def compare(im, fs, names):
    callers(im)
    predictions = forecast(redact(im, 0), fs, names)
    require(predictions == forecast(redact(im, 255), fs, names), 'redaction')
    records, original, placed = [], b'', b''
    for s, name, fields in zip(TARGETS, names, predictions, strict=True):
        obj, body, rel = fs[name]
        require((len(body), len(fields)) == TARGETS[s], 'source extent or field count')
        target = im.body(s)
        masks = [u for u, _ in rel]
        raw = R.compare(body, target, masks)
        linked = link(s, body, fields)
        require(raw['relocation_qualified'] and linked == target, 'comparison')
        for index, row in enumerate(fields):
            shifted = fields.copy()
            shifted[index] = dict(row, destination=row['destination']+8)
            require(link(s, body, shifted) != target, 'shifted destination')
        bad = bytes([body[0]^1]) + body[1:]
        require(not R.compare(bad, target, masks)['relocation_qualified'], 'opcode')
        try:
            R.compare(body[:-1], target, masks)
        except ValueError as error:
            require('extent' in str(error), 'wrong rejection')
        else:
            raise ValueError('short candidate')
        print(hex(s), 'unlinked', raw['raw_equal_bytes'], 'linked', len(linked),
              'fields', len(fields), 'destinations', sorted({hex(u['destination']) for u in fields}))
        spot.unwind(im, obj, name, s)
        records.append(dict(start=s, end=im.ends[s], source_offset=len(placed),
                            symbol=R.short(name), basis='literals', comparison=raw,
                            source_body_sha256=R.digest(body), placed_sha256=R.digest(linked), target_body_sha256=R.digest(target),
                            unlinked_sha256=R.digest(body), placements=fields, relocations=masks))
        original += body
        placed += linked
    print('00/ff predictions agree. Rejected 46 shifts, two opcode flips and two short extents.')
    doc = dict(target_sha256=R.SHA, callers=PATHS, records=records)
    return records, {'comparison.json': (json.dumps(doc, separators=(',', ':'))+'\n').encode(),
                     'unlinked.bin': original, 'bodies.bin': placed}


def register(im, records, files):
    R.REL = HERE.relative_to(ROOT).as_posix()
    R.CRATE = 'probe..Retracement'
    require(R.register(im, [dict(r, refers=[]) for r in records]) == (2, 2351), 'already covered')
    windows = {}
    for w in json.loads(R.SHARD.read_text(encoding="utf-8"))['windows']:
        if w['source']['path'] != R.REL + '/bodies.bin':
            continue
        require(w['component'] == 'action-wire' and 'dependency' not in w, 'ownership')
        w['source']['path'] = R.REL + '/unlinked.bin'
        mode = 'compact' if w['start'] == 0x51a0c40 else 'pretty'
        w['label'] = f'TrailingStopOrderAction retracement ({mode} JSON)'
        w['boundary_basis'] = 'Complete #115 .text FDE, tag 89 retracement field path and Rust STT_FUNC'
        windows[w['id']] = w
    pins = json.loads((ROOT / 'research/byte-windows.json').read_text(encoding="utf-8"))['evidence_sha256']
    pins.update({R.REL+'/'+k: R.digest(v) for k, v in files.items()})
    replace_windows(ROOT, windows, pins)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('directory', type=Path)
    for option in ('build', 'write', 'register', 'plain'):
        parser.add_argument('--' + option, action='store_true')
    args = parser.parse_args()
    print('RE-005 #3912 node #115', R.SHA)
    image = R.Image(R.NODE.read_bytes())
    if args.build:
        build(args.directory, args.plain)
    names, fs = extract(args.directory)
    if args.plain:
        lengths = [len(fs[n][1]) for n in names]
        print('plain String control', lengths)
        require(lengths == [609, 1824], 'plain control changed')
        sys.exit(0)
    records, files = compare(image, fs, names)
    for file, data in files.items():
        if args.write:
            (HERE / file).write_bytes(data)
        require((HERE / file).read_bytes() == data, file)
        print(file, R.digest(data))
    if args.register:
        register(image, records, files)
