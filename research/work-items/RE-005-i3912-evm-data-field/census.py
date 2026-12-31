"""RE-005 #3912. SendToEvmWithDataAction JSON data field. Static ELF replay."""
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
A = 0x59d7580
B = 0x59d7649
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
            if '4Data' in name and '15serialize_field' in name and 'PrettyFormatter' in name:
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
    root, defs, paths, dup, shared = extract(folder/'borrowed')
    code, refs = defs[root]
    obj = ELFFile(io.BytesIO(paths[root].read_bytes()))
    sym, = obj.get_section_by_name('.symtab').get_symbol_by_name(root)
    require(sym['st_info']['type'] == 'STT_FUNC' and sym['st_value'] == 0 and
            sym['st_size'] == obj.get_section(sym['st_shndx']).data_size == B-A, 'whole symbol')
    masks = [m for m, _ in refs]
    target = image.body(A)
    result = compare(code, target, masks)
    require(image.ends[A] == B and result['relocation_qualified'] and len(masks) == 8, 'body')
    expected = {23:0x45a158,33:0x510d230,96:0x50b45f0,137:0x64e0b08,146:0x91c251,
                153:0x64a1eb8,164:0x64df730,188:0x5963a10}
    edges = []
    for m,(kind,value) in refs:
        off = m['offset']
        dest = image.operand(A,off)
        require(expected.pop(off)==dest and m['width']==4 and m['addend']==-4 and
                code[off:off+4]==bytes(4),'operand')
        edge = dict(offset=off,destination=dest)
        edges.append(edge)
        if kind=='bytes':
            require(m['kind']==2 and lib['refers'](image,A,off,(kind,value)),'literal')
            edge['literal'] = bytes.fromhex(value).decode()
            if off==23:
                require(edge['literal']=='data' and not lib['refers'](image,A,off,('bytes',b'Data'.hex())),'key')
        elif kind=='data':
            require(m['kind']==2 and off==153,'location')
            edge['location']=location(obj,root,off,image,dest,dynamic)
        elif kind=='symbol' and m['kind']==9:
            sym,ptr = {137:('5Error6syntax',0x5c54800),164:('5panic',0x1680e60)}[off]
            require(sym in value and dynamic[dest]==ptr,'GOT')
            edge.update(symbol=value,pointee=ptr)
        else:
            require(m['kind']==4 and kind=='symbol' and code[off-1]==0xe8,'call')
            key = value.removeprefix('unlikely.')
            require(key not in dup,'ambiguous definition')
            candidate,_ = defs[key]
            lengths = (len(candidate),len(image.body(dest)))
            require(lengths=={33:(515,520),96:(228,235),188:(298,142)}[off], 'helper')
            edge.update(symbol=key,source_size=lengths[0],target_size=lengths[1],
                        source_sha256=digest(candidate),target_sha256=digest(image.body(dest)))
    require(not expected,'complete')
    return dict(start=A,end=B,symbol=root,source_offset=0,source_body_sha256=digest(code),
                target_body_sha256=digest(target),relocations=masks,edges=edges,comparison=result),code,paths[root]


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
                   if r['r_info_type'] in (6, 8) and r['r_offset'] in (0x64e0b08, 0x64df730, 0x64a1eb8)}
    require(image.at(0x592bcf7,1)==b'\xe8' and image.operand(0x592bb00,0x1f8)==A,'caller')
    row, code, path = measure(args.first, image, dynamic)
    require(measure(args.repeat, image, dynamic)[:2] == (row, code), 'repeat')
    print(hex(A), hex(B), row['comparison']['raw_equal_bytes'], 'raw', row['comparison']['non_relocation_bytes'],
          'fixed, 8 fields')
    frame.unwind(image, path, row['symbol'], A)
    n, fs, _, _, _ = extract(args.first/'owned')
    b, f = fs[n]
    require(len(b) == 208 and b==extract(args.repeat/'owned')[1][n][0], 'owned control')
    print('owned', len(b), digest(b))
    for edge in row['edges']:
        print(edge['offset'],hex(edge['destination']),edge.get('literal',edge.get('location','')),
              edge.get('source_size','-'),edge.get('target_size','-'),hex(edge.get('pointee',0)))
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
    print('Three same-build helper extent mismatches. Only the field receives credit.')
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
    w = dict(id='node115-aw-evm-data-59d7580', component='foundation', dependency='vendored-crates', target='node115',
             start=A, end=B, label='serde_json SerializeStruct::serialize_field for SendToEvmWithDataAction data', target_body_sha256=digest(raw),
             source_kind='Rust 1.95.0 ThinLTO, outlined serde_json string contents',
             boundary_basis='Whole STT_FUNC and target FDE, CFI and two literals',
             evidence=evidence, source=dict(path=str(body.relative_to(ROOT)), encoding='binary', offset=0,
             body_sha256=digest(code)), relocations=dict(path=evidence, pointer=['records',0,'relocations']))
    registry = load()
    hits = [r for r in registry['windows'] if r['target'] == 'node115' and r['start'] < B and r['end'] > A]
    require(hits == [w] or (args.register and not hits), 'occupied')
    if args.register:
        upsert_windows([w], shard='research/byte-windows/dep-vendored-crates-06.json', evidence=pins)
    else:
        require(pins.items() <= registry['evidence_sha256'].items(), 'pins')


if __name__ == '__main__':
    main()
