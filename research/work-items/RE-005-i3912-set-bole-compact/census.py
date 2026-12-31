"""RE-005 #3912. Compact SetBole from the vote writer. Static ELF replay."""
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
A = 0x53ac3c0
B = 0x53adbae
lib = runpy.run_path(str(BASE/'RE-010-alt-action-serializers/rebuild.py'))
sys.path.insert(0, str(BASE/'RE-005-i3912-settlement-iterator'))
from census import frame
from byte_progress import require, digest, compare
from vaults_registry_i3925 import load, upsert_windows

LOCATIONS = {
    0x64a8048: (2032, 9), 0x64a8090: (1989, 9), 0x64a80a8: (510, 42),
    0x64a80c0: (606, 42), 0x64a80d8: (747, 42), 0x64a80f0: (768, 42),
}
SLOTS = {0x64df508: ("memcpy", "memcpy"), 0x64df730: ("5panic", 0x1680e60),
         0x64df848: ("24panic_const_sub_overflow", 0x1681e40)}


def location(obj, name, offset, image, address, dynamic):
    symbols = obj.get_section_by_name(".symtab")
    function, = symbols.get_symbol_by_name(name)
    sec = obj.get_section(function["st_shndx"])
    field, = [r for r in obj.get_section_by_name(".rela"+sec.name).iter_relocations()
              if r["r_offset"] == function["st_value"] + offset]
    sym = symbols.get_symbol(field["r_info_sym"])
    loc = obj.get_section(sym["st_shndx"])
    require(field["r_info_type"] == 2 and field["r_addend"] == -4 and sym["st_value"] == 0, "PC32")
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
    roots = []
    for path in sorted(folder.glob('test.*.rcgu.o')):
        if path.read_bytes()[:4] != b'\x7fELF':
            continue
        for name, b, refs in lib['read_object'](path)[0]:
            if '7SetBole' in name and '9serialize' in name and len(b) > 5000:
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
    return root, defs, paths, dup


def measure(folder, image, dynamic):
    root, defs, paths, dup = extract(folder/'word')
    code, refs = defs[root]
    obj = ELFFile(io.BytesIO(paths[root].read_bytes()))
    sym, = obj.get_section_by_name('.symtab').get_symbol_by_name(root)
    require(sym['st_info']['type'] == 'STT_FUNC' and sym['st_value'] == 0 and
            sym['st_size'] == obj.get_section(sym['st_shndx']).data_size == B-A, 'whole symbol')
    masks = [m for m, _ in refs]
    target = image.body(A)
    result = compare(code, target, masks)
    require(image.ends[A] == B and result['relocation_qualified'] and len(masks) == 161, 'body')
    edges, helpers, mapping, literals = [], {}, {}, []
    for m, (kind, value) in refs:
        off = m['offset']
        dest = image.operand(A, off)
        require(m['addend'] == -4 and code[off:off+4] == bytes(4) and m['width'] == 4, 'RELA')
        edge = dict(offset=off, destination=dest)
        edges.append(edge)
        if kind == 'symbol' and m['kind'] == 4:
            require(code[off-1] == 0xe8 and value not in dup, 'direct target')
            body, children = defs[value]
            mapping.setdefault(value, set()).add(dest)
            native = image.body(dest)
            info = helpers.setdefault(dest, dict(symbol=value, source_size=len(body), target_size=len(native),
                source_sha256=digest(body), target_sha256=digest(native), sites=[]))
            require(info['symbol'] == value, 'shared target')
            info['sites'].append(off)
            if dest == 0x506d150:
                require(len(body) == 569 and len(native) == 418, 'address mismatch')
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
            require((off, dest) == (4047, 0x64a80d8), 'location')
            edge['site'] = location(obj, root, off, image, dest, dynamic)
        else:
            require(m['kind'] == 2 and lib['refers'](image, A, off, (kind, value)), 'constant')
            if kind == 'bytes':
                edge['literal'] = bytes.fromhex(value).decode()
                literals.append(edge['literal'])
            else:
                require(kind == 'table' and dest == 0x922a5c and len(value) == 18 and
                        all(0 <= t < len(code) for t in value), 'dispatch')
                edge['entries'] = value
    require(len(literals) == 44 and len(helpers) == 16 and
            sum(len(row['sites']) for row in helpers.values()) == 113, 'edges')
    require([v for v in mapping.values() if len(v) > 1] == [{0x5438050, 0x5438d60}], 'twins')
    for target_va in (0x5438050, 0x5438d60):
        item = helpers[target_va]
        item['destinations'] = [image.operand(target_va, m['offset']) for m in item['relocations']]
        require(item['destinations'] == [0x5083710, 0x9254b5, 0x64a80d8, 0x64df730], 'twin operands')
    for parent, site, dest in [(0x53affb0, 0x53b0360, 0x5124550), (0x5124550, 0x512465b, A)]:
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
                   if r['r_info_type'] in (6, 8) and r['r_offset'] in (*SLOTS, 0x64a80d8)}
    row, code, path = measure(args.first, image, dynamic)
    require(measure(args.repeat, image, dynamic)[:2] == (row, code), 'repeat')
    print(hex(A), hex(B), row['comparison']['raw_equal_bytes'], 'raw', row['comparison']['non_relocation_bytes'],
          'fixed, 161 fields, 44 literals, 18 variants')
    frame.unwind(image, path, row['symbol'], A)
    for mode, size, diffs in [('scalar', 6141, None), ('nonzero', 6126, 17), ('unvalidated', 6126, 0)]:
        n, fs, _, _ = extract(args.first/mode)
        b, f = fs[n]
        require(len(b) == size, mode)
        if diffs is not None:
            require(len(compare(b, image.body(A), [m for m, _ in f])['non_relocation_difference_offsets'])
                    == diffs, 'control '+mode)
        print(mode, size, diffs, digest(b))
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
    print('112/113 direct sites matched. Address entry 0x506d150 differs. Both field twins reach 0x5083710.')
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
    w = dict(id='node115-aw-set-bole-compact-53ac3c0', component='action-wire', target='node115',
             start=A, end=B, label='SetBole compact JSON Serialize', target_body_sha256=digest(raw),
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
