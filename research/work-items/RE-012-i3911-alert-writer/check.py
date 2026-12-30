"""Compare the #115 alert writer and its pretty serializer without executing them."""
import argparse
import importlib.util
import json
from pathlib import Path
import struct
import sys

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(HERE.parent/'RE-012-i3911-a-savep'))
from verify_savep import (Driver, SHA256, WRITER, check_writer, compare, displacement,
                          eh_frame_records, image, require, row, sections, sha, stable)

PRETTY, MEMBER, RESERVE = 0x4783f20, 0x4777cc0, 0x4787e90
KEY = b'bucket_limit_mult_threshold'
# In the unmatched parent only the map call changes position.
PARENT = [0x64e0938, 0x4659e5, 0x159fca0, 0x477be60, 0x7e1c4f, 0x4778560,
          0x47789c0, 0x64df480, 0x7e1594, PRETTY, 0x64e0028, 0x64e09e8,
          0x64df4a0, 0x64df4a0, 0x4773ef0, 0x64df4a0, 0x4773fc0,
          0x64df498, 0x64df4a0, 0x63f0a50]
CHILD = [0x7e1c4f, MEMBER, 0x64df508, RESERVE, RESERVE, RESERVE, RESERVE,
         0x6497608, 0x64df520, 0x64975f0, 0x64df848]
GOT = {
    0x64e0938: ('next_back', 0x5cab560), 0x64df480: ('_rjem_malloc', 0x6355830),
    0x64e0028: ('7prepare', 0x15020f0), 0x64e09e8: ('5stage', 0x15024a0),
    0x64df4a0: ('_rjem_sdallocx', 0x635de30), 0x64df498: ('handle_error', 0x141e264),
    0x64df520: ('panic_const_add_overflow', 0x1681da0),
    0x64df848: ('panic_const_sub_overflow', 0x1681e40),
}
DIRECT = {
    0x159fca0: 'eq_ignore_ascii_case', 0x477be60: 'write_map_len', 0x4778560: 'write_str',
    0x47789c0: 'write_uint', PRETTY: 'AlertConfig$GT$9serialize', 0x4773ef0: 'savep28',
    0x4773fc0: 'savep28', MEMBER: 'serialize_entry', RESERVE: 'do_reserve_and_handle',
}
LITERALS = {0x4659e5: b'rmp', 0x7e1c4f: KEY, 0x7e1594: b'  '}


def data_ref(im, units, obj, symbol, dest):
    owner, sec, pos = units.data(obj, symbol)
    data = owner.data[sec][pos:]
    if dest in LITERALS:
        literal = LITERALS[dest]
        require(data == literal == im.read(dest, len(literal)), 'literal')
        return dict(literal=literal.decode())
    line = {0x6497608: 2022, 0x64975f0: 2032}[dest]
    (offset, kind, addend, path), = owner.rela(sec)
    require((offset, kind) == (0, 1), 'Location path')
    file, name, start = units.data(owner, path)
    size, ln, col = struct.unpack_from('<QII', data, 8)
    source = file.data[name][start+addend:start+addend+size]
    n, x, y = struct.unpack('<QII', im.read(dest+8, 16))
    native = im.read(im.relative()[dest], n)
    require((ln, col) == (x, y) == (line, 9) and source.endswith(b'serde_json-1.0.154/src/ser.rs')
            and native.endswith(b'serde_json/src/ser.rs'), 'Location coordinates')
    return dict(line=line, column=col, target_file_size=n,
                target_file_sha256=sha(native), path_equal=source == native)


def bind(im, units, fn, rec, destinations):
    obj, _, sec, _ = fn
    start = rec['start']
    target = bytes.fromhex(rec['target'])
    bindings = []
    for (off, kind, add, sym), dest in zip(obj.rela(sec), destinations, strict=True):
        site = off + (4 if start == WRITER and off == 331 else 0)
        symbol = stable(sym[0])
        edge = dict(offset=off, native_offset=site, destination=dest, symbol=symbol)
        require(add == -4 and displacement(start, target, site) == dest, 'referent')
        if dest in GOT:
            marker, address = GOT[dest]
            require(kind == 9 and marker in symbol and im.relative()[dest] == address, 'GOT')
            edge['pointee'] = address
        elif dest in DIRECT:
            require(kind == 4 and DIRECT[dest] in symbol and target[site-1] == 0xe8, 'callee')
            sub = units.func(obj, sym)
            child = row(im, units, dest, sub, 0)
            edge.update(source_bytes=len(sub[3]), native_bytes=child['end']-dest,
                        source_sha256=child['source_body_sha256'],
                        callee_qualified=bool(child['comparison'] and child['comparison']['relocation_qualified']))
        elif dest == 0x64df508:
            require(kind == 9 and symbol == im.imports[dest] == 'memcpy', 'memcpy')
        elif dest == 0x63f0a50:
            stub = im.read(dest, 6)
            require(kind == 4 and stub[:2] == b'\xff\x25' and
                    im.imports[displacement(dest, stub, 2)] == symbol == '_Unwind_Resume', 'resume')
        else:
            require(kind == 2, 'data kind')
            edge.update(data_ref(im, units, obj, sym, dest))
        bindings.append(edge)
    return bindings


def frame(data, pos):
    return data[pos:pos+4+struct.unpack_from('<I', data, pos)[0]]


def unwind(im, out, fn, info):
    hits = []
    for file in out.glob('driver.model.*.o'):
        with file.open('rb') as stream:
            elf = ELFFile(stream)
            for sym in elf.get_section_by_name('.symtab').get_symbol_by_name(fn[1]) or []:
                if not sym['st_size']:
                    continue
                section = elf.get_section(sym['st_shndx'])
                require(sym['st_info']['type'] == 'STT_FUNC' and sym['st_value'] == 0 and
                        sym['st_size'] == section.data_size and section.data() == fn[3], 'function')
                links = elf.get_section_by_name('.rela.eh_frame')
                names = elf.get_section(links['sh_link'])
                field, = (r for r in links.iter_relocations()
                          if names.get_symbol(r['r_info_sym'])['st_shndx'] == sym['st_shndx'])
                require((field['r_info_type'], field['r_addend']) == (2, 0), 'FDE link')
                hits.append(frame(elf.get_section_by_name('.eh_frame').data(), field['r_offset']-8))
    compiled, = hits
    native = frame(im.blob, info['fde'])
    table = fn[0].data.get('.gcc_except_table.' + fn[1], b'')
    require(len(table) == (36 if info['lsda'] else 0), 'LSDA presence')
    target = im.read(info['lsda'], len(table)) if table else b''
    pos = 21 if table else 17
    require(native[:4] == compiled[:4] and native[12:17] == compiled[12:17] and
            native[pos:] == compiled[pos:] and (table == target) == (not table), 'CFI or LSDA')
    return dict(frame=info, source_fde=compiled.hex(), target_fde=native.hex(),
                source_lsda=table.hex(), target_lsda=target.hex())


def qualified(raw, native, relas):
    score = compare(raw, native, relas)
    return score['relocation_qualified'] and all(
        displacement(PRETTY, native, r['offset']) == dest for r, dest in zip(relas, CHILD, strict=True))


def run(im, frames, work):
    units = Driver(work/'direct')
    parent = units.writer()
    pretty = units.child(parent, 531, 'AlertConfig')
    baseline = Driver(work/'callback')
    callback = baseline.writer()
    require(len(callback[3]) == 855, 'callback control')
    rows = []
    for pc, fn, dests in [(PRETTY, pretty, CHILD), (WRITER, parent, PARENT)]:
        rec = row(im, units, pc, fn, 0)
        rec['bindings'] = bind(im, units, fn, rec, dests)
        rec['unwind'] = unwind(im, work/'direct', fn, frames[pc])
        score = rec['comparison']
        require(score['relocation_qualified'] == (pc == PRETTY), 'qualification')
        rows.append(rec)
    good, partial = rows
    good.update(component='transport', function='pretty')
    partial['source_hex'] = parent[3].hex()
    require(partial['comparison']['equal_non_relocation_bytes'] == 748, 'parent drift')
    target = bytes.fromhex(good['target'])
    require(qualified(pretty[3], target, good['relocations']), 'pretty')
    for pos in range(len(target)):
        bad = bytearray(target)
        bad[pos] ^= 1
        require(not qualified(pretty[3], bad, good['relocations']), 'undetected flip')
    control = row(im, baseline, WRITER, callback, 0)
    control['source_hex'] = callback[3].hex()
    return dict(target_sha256=SHA256, records=[good], parent=partial, callback=control), pretty[3]


def register(report):
    spec = importlib.util.spec_from_file_location(
        'forwarders', HERE.parent/'RE-012-node115-channel-forwarder-workers/rebuild.py')
    reg = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(reg)
    reg.PACKET = reg.LINK.PACKET = HERE
    reg.LINK.REL = HERE.relative_to(ROOT).as_posix()
    reg.LINK.ID = 'transport-alert-writer'
    reg.LINK.FUNCTIONS = {'pretty': (PRETTY, 'IP alert configuration pretty JSON serializer')}
    reg.SHARD = ROOT/'research/byte-windows/fp-transport.json'
    pretty = reg.SHARD.read_text(encoding="utf-8").startswith('{\n  "schema_version"')
    reg.register(report)
    if pretty:
        reg.SHARD.write_text(json.dumps(json.loads(reg.SHARD.read_text(encoding="utf-8")), indent=2)+'\n', encoding="utf-8")


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('work', type=Path)
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--register', action='store_true')
    args = parser.parse_args()
    im = image()
    require(sha(im.blob) == SHA256, 'node #115')
    check_writer(im)
    frames = {r['start']: r for r in eh_frame_records(im.blob, sections(im.blob))[1]}
    require(im.read(0x477df22, 19).hex() == '488d7c24404c89f64c89fa4889e9e85b5cffff', 'writer caller')
    result, raw = run(im, frames, args.work/'first')
    require((result, raw) == run(im, frames, args.work/'second'), 'rebuild drift')
    for name, data in [('records.json', (json.dumps(result, sort_keys=True, indent=2)+'\n').encode()),
                       ('rebuilt.bin', raw)]:
        if args.write:
            (HERE/name).write_bytes(data)
        require((HERE/name).read_bytes() == data, name)
    if args.register:
        register(result)
    print(HERE.name, SHA256, 'two builds equal')
    for rec in result['records'] + [result['parent'], result['callback']]:
        score = rec['comparison']
        print(hex(rec['start']), rec['source_size'], 'vs', rec['end']-rec['start'],
              'raw', score['raw_equal_bytes'] if score else None,
              'equal outside fields', score['equal_non_relocation_bytes'] if score else None,
              'RELA', len(rec['relocations']))
    print('518 single-byte flips rejected. CFI equal. Parent LSDA differs.')
