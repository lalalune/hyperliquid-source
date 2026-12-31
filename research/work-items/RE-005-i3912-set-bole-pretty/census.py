"""RE-005 #3912. Pretty SetBole from the vote writer. Static ELF replay."""
import argparse
import io
import json
from pathlib import Path
import runpy
import struct
import sys

from elftools.elf.elffile import ELFFile

ROOT = Path.cwd()
BASE = ROOT / 'research/work-items'
HERE = Path(__file__).resolve().parent
A = 0x53abbf0
B = 0x53ac3b2
lib = runpy.run_path(str(BASE/'RE-010-alt-action-serializers/rebuild.py'))
sys.path.insert(0, str(BASE/'RE-005-i3912-settlement-iterator'))
from census import frame
from byte_progress import require, digest, compare
from vaults_registry_i3925 import load, upsert_windows

LOCATIONS = {
    0x64a1eb8: (664, 42), 0x64a8090: (1989, 9), 0x64a80a8: (510, 42),
    0x64a80c0: (606, 42), 0x64a80d8: (747, 42), 0x64a80f0: (768, 42),
}
SLOTS = {0x64df508: ("memcpy", "memcpy"), 0x64df730: ("5panic", 0x1680e60),
         0x64df848: ("24panic_const_sub_overflow", 0x1681e40)}


def location(obj, name, offset, image, address, dynamic):
    symbols = obj.get_section_by_name(".symtab")
    symbol, = symbols.get_symbol_by_name(name)
    sec = obj.get_section(symbol["st_shndx"])
    if offset is not None:
        field, = [r for r in obj.get_section_by_name(".rela"+sec.name).iter_relocations()
                  if r["r_offset"] == symbol["st_value"] + offset]
        symbol = symbols.get_symbol(field["r_info_sym"])
        sec = obj.get_section(symbol["st_shndx"])
        require(field["r_info_type"] == 2 and field["r_addend"] == -4, "PC32")
    require(symbol["st_value"] == 0, 'location start')
    loc = sec
    ptr, = obj.get_section_by_name(".rela"+loc.name).iter_relocations()
    require(ptr["r_info_type"] == 1 and ptr["r_offset"] == 0, "location pointer")
    file = symbols.get_symbol(ptr["r_info_sym"])
    start = file["st_value"] + ptr["r_addend"]
    file_data = obj.get_section(file["st_shndx"]).data()
    zero, n, line, col = struct.unpack("<QQII", loc.data())
    raw, length, y, x = struct.unpack("<QQII", image.at(address, 24))
    require(zero == raw == 0 and (line, col) == (y, x) == LOCATIONS[address], "location coordinates")
    require(file_data[start:start+n].endswith(b"/src/ser.rs")
          and dynamic[address] == 0x449ad3 and length == 59
          and image.at(dynamic[address], length).endswith(b"/serde_json/src/ser.rs"), "serializer file")
    return [line, col]


def extract(folder):
    defs, paths, dup = {}, {}, set()
    roots, shared = [], {}
    for path in sorted(folder.glob('test.*.rcgu.o')):
        if path.read_bytes()[:4] != b'\x7fELF':
            continue
        functions, data = lib['read_object'](path)
        shared.update({n: (path, v) for n, v in data.items()})
        for name, b, refs in functions:
            if '7SetBole' in name and '9serialize' in name and 'PrettyFormatter' in name and len(b) > 1500:
                roots.append((path, name))
            if name in defs:
                dup.add(name)
            defs[name] = b, refs
            paths[name] = path
    (path, root), = roots
    for name, b, refs in lib['read_object'](path)[0]:
        defs[name] = b, refs
        paths[name] = path
        dup.discard(name)
    return root, defs, paths, dup, shared


def measure(folder, image, dynamic):
    root, defs, paths, dup, shared = extract(folder/'shared')
    code, refs = defs[root]
    obj = ELFFile(io.BytesIO(paths[root].read_bytes()))
    sym, = obj.get_section_by_name('.symtab').get_symbol_by_name(root)
    require(sym['st_info']['type'] == 'STT_FUNC' and sym['st_value'] == 0 and
            sym['st_size'] == obj.get_section(sym['st_shndx']).data_size == B-A, 'whole symbol')
    masks = [m for m, _ in refs]
    target = image.body(A)
    result = compare(code, target, masks)
    require(image.ends[A] == B and result['relocation_qualified'] and len(masks) == 89, 'body')
    edges, helpers, mapping, literals = [], {}, {}, []
    for m, (kind, value) in refs:
        off = m['offset']
        dest = image.operand(A, off)
        require(m['addend'] == -4 and code[off:off+4] == bytes(4) and m['width'] == 4, 'RELA')
        edge = dict(offset=off, destination=dest)
        edges.append(edge)
        if kind == 'symbol' and m['kind'] == 2:
            source, (kind, resolved) = shared[value]
            if kind == 'data':
                require((off, dest) == (1932, 0x64a1eb8), 'external location')
                edge['site'] = location(ELFFile(io.BytesIO(source.read_bytes())), value, None,
                                        image, dest, dynamic)
                continue
            require(kind == 'bytes', 'shared literal')
            value = resolved
        if kind == 'symbol' and m['kind'] == 4:
            require(code[off-1] in (0xe8, 0xe9) and value not in dup, 'direct target')
            body, children = defs[value]
            mapping.setdefault(value, set()).add(dest)
            native = image.body(dest)
            info = helpers.setdefault(dest, dict(symbol=value, source_size=len(body), target_size=len(native),
                source_sha256=digest(body), target_sha256=digest(native), sites=[]))
            require(info['symbol'] == value, 'shared target')
            info['sites'].append(off)
            if len(body) != len(native):
                require((len(body), len(native)) == {0x5325580: (691, 724), 0x5329790: (786, 1111), 0x532ba20: (672, 977),
                        0x532af80: (695, 977), 0x5325860: (716, 1027), 0x5438fc0: (70, 631), 0x532a800: (578, 993), 0x5963a10: (298, 142)}[dest], 'unmatched helper')
                continue
            fields = [field for field, _ in children]
            comp = compare(body, native, fields)
            require(comp['relocation_qualified'], 'helper '+hex(dest))
            info.update(relocations=fields, raw=comp['raw_equal_bytes'], fixed=comp['non_relocation_bytes'])
        elif kind == 'symbol':
            suffix, point = SLOTS[dest]
            require(m['kind'] == 9 and dynamic[dest] == point and value.endswith(suffix), 'GOT')
            edge.update(symbol=value, pointee=point)
        elif kind == 'data':
            require((off, dest) == (1907, 0x64a80d8), 'location')
            edge['site'] = location(obj, root, off, image, dest, dynamic)
        else:
            require(m['kind'] == 2 and lib['refers'](image, A, off, (kind, value)), 'constant')
            if kind == 'bytes':
                edge['literal'] = bytes.fromhex(value).decode()
                literals.append(edge['literal'])
            else:
                require(kind == 'table' and dest == 0x922a14 and len(value) == 18 and
                        all(0 <= t < len(code) for t in value), 'dispatch')
                edge['entries'] = value
    require(len(literals) == 44 and len(helpers) == 20 and
            sum(len(row['sites']) for row in helpers.values()) == 40 and
            sum(len(row['sites']) for row in helpers.values() if 'fixed' in row) == 27, 'edges')
    twins = {0x5438740, 0x5438290}
    require([v for v in mapping.values() if len(v) > 1] == [twins], 'optional word helpers')
    for va in twins:
        info = helpers[va]
        info['destinations'] = [image.operand(va, f['offset']) for f in info['relocations']]
        require(info['destinations'] == [0x5098b20, 0x9254b5, 0x64a80d8, 0x64df730],
                'optional word targets')
    for va, literal in [(0x54389d0, 'y'), (0x5438d90, 'a')]:
        info = helpers[va]
        first, ref = defs[info['symbol']][1][0]
        require(ref == ('bytes', literal.encode().hex()) and
                lib['refers'](image, va, first['offset'], ref), 'specialized field')
        info['key'] = literal
        info['key_va'] = image.operand(va, first['offset'])
    require(image.operand(0x53bf840, 0x53bfbd6-0x53bf840) == 0x924a3b and
            image.at(0x924a3b, 2) == b'DD', 'tag')
    for parent, site, dest in [(0x53bf840, 0x53bfbf0, 0x512df80), (0x512df80, 0x512e0d0, A)]:
        require(parent <= site < image.ends[parent]-4 and image.at(site, 1) == b'\xe8' and
                image.operand(parent, site+1-parent) == dest, 'inbound call')
    for item in helpers.values():
        item["symbol"] = item["symbol"].split(".llvm.")[0]
    return dict(start=A, end=B, symbol=root, source_offset=0, source_body_sha256=digest(code),
                target_body_sha256=digest(target), relocations=masks, edges=edges, comparison=result,
                helpers={hex(a): helpers[a] for a in sorted(helpers)}), code, paths[root]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('first', type=Path)
    parser.add_argument('repeat', type=Path)
    group = parser.add_mutually_exclusive_group()
    group.add_argument('--record', action='store_true')
    group.add_argument('--register', action='store_true')
    args = parser.parse_args()
    image = lib['Image'](lib['NODE'].read_bytes())
    require(digest(image.data) == lib['SHA'] and args.first.resolve() != args.repeat.resolve(), 'inputs')
    print('Linux x86-64 node #115', lib['SHA'])
    with lib['NODE'].open('rb') as f:
        elf = ELFFile(f)
        table = elf.get_section_by_name('.rela.dyn')
        symbols = elf.get_section(table['sh_link'])
        dynamic = {r['r_offset']: r['r_addend'] if r['r_info_type'] == 8
                   else symbols.get_symbol(r['r_info_sym']).name for r in table.iter_relocations()
                   if r['r_info_type'] in (6, 8) and r['r_offset'] in (*SLOTS, 0x64a80d8, 0x64a1eb8)}
    row, code, path = measure(args.first, image, dynamic)
    require(measure(args.repeat, image, dynamic)[:2] == (row, code), 'repeat')
    print(hex(A), hex(B), row['comparison']['raw_equal_bytes'], 'raw', row['comparison']['non_relocation_bytes'],
          'fixed, 89 fields, 44 literals, 18 variants')
    frame.unwind(image, path, row['symbol'], A)
    n, fs, _, _, _ = extract(args.first/'single')
    b, f = fs[n]
    require(len(b) == 3928, 'control without Additional')
    print('single', len(b), digest(b))
    for dest, item in row['helpers'].items():
        print(dest, item['source_size'], item['target_size'], len(item['sites']), item.get('fixed'))
    def accepted(b):
        return len(b) == len(code) and compare(code, b, row['relocations'])['relocation_qualified'] and all(
            A+e['offset']+4+struct.unpack_from('<i', b, e['offset'])[0] == e['destination'] for e in row['edges'])
    raw = image.body(A)
    require(accepted(raw) and not accepted(raw[:-1]) and not accepted(raw+b'\0'), 'bounds')
    for i in range(len(raw)):
        bad = bytearray(raw)
        bad[i] ^= 1
        require(not accepted(bad), 'mutation')
    print('Rejected both extent changes and every one-bit-per-byte mutation.')
    print('27/40 direct sites qualified. Only the SetBole body is registered.')
    data = (json.dumps(dict(target_sha256=lib['SHA'], records=[row]), indent=2, sort_keys=True)+'\n').encode()
    body, proof = HERE/'bodies.bin', HERE/'census.json'
    for file, blob in [(body, code), (proof, data)]:
        if args.record:
            file.write_bytes(blob)
        require(file.read_bytes() == blob, file.name)
        print(file.name, digest(blob))
    if args.record:
        return
    pins = {str(p.relative_to(ROOT)): digest(p.read_bytes()) for p in (body, proof)}
    evidence = str(proof.relative_to(ROOT))
    w = dict(id='node115-aw-set-bole-pretty-53abbf0', component='action-wire', target='node115',
             start=A, end=B, label='SetBole pretty JSON Serialize', target_body_sha256=digest(raw),
             source_kind='Rust 1.95.0 ThinLTO, outlined serde_json string contents',
             boundary_basis='Whole STT_FUNC and target FDE, CFI and 18 case offsets',
             evidence=evidence, source=dict(path=str(body.relative_to(ROOT)), encoding='binary', offset=0,
             body_sha256=digest(code)), relocations=dict(path=evidence, pointer=['records',0,'relocations']))
    registry = load()
    hits = [r for r in registry['windows'] if r['target'] == 'node115' and r['start'] < B and r['end'] > A]
    require(hits == [w] or (args.register and not hits), 'occupied')
    if args.register:
        upsert_windows([w], shard='research/byte-windows/fp-action-wire.json', evidence=pins)
    else:
        require(pins.items() <= registry['evidence_sha256'].items(), 'pins')


if __name__ == '__main__':
    main()
