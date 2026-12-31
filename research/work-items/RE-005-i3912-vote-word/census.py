"""RE-005 #3912. Pretty JSON numeric newtype from the vote writer. Static ELF replay."""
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
A = 0x532a800
B = 0x532abe1
lib = runpy.run_path(str(BASE/'RE-010-alt-action-serializers/rebuild.py'))
sys.path.insert(0, str(BASE/'RE-005-i3912-settlement-iterator'))
from census import frame
from byte_progress import require, digest, compare
from vaults_registry_i3925 import load, upsert_windows

mode = runpy.run_path(str(BASE/'RE-005-i3912-vote-mode/census.py'))
SLOTS = {0x64df508: 'memcpy', 0x64a8078: 0x449ad3, 0x64df520: 0x1681da0,
         0x64df498: 0x141e264, 0x64df848: 0x1681e40, 0x64a1a08: 0x43eb44,
         0x64e13d8: 0x946dcc, 0x64e13e0: 0x946ecc, 0x64df6b8: 0x1680e80}


def slots():
    with lib['NODE'].open('rb') as f:
        elf = ELFFile(f)
        table = elf.get_section_by_name('.rela.dyn')
        symbols = elf.get_section(table['sh_link'])
        actual = {r['r_offset']: r['r_addend'] if r['r_info_type'] == 8
                  else symbols.get_symbol(r['r_info_sym']).name for r in table.iter_relocations()
                  if r['r_info_type'] in (6, 8) and r['r_offset'] in SLOTS}
    require(actual == SLOTS, 'GOT and locations')


def selected(folder):
    _, caller, resolve, shared = mode['extract'](folder)
    prior, sites = resolve(caller)
    (root,) = [v for f, (k, v) in sites if k == 'symbol' and '13write_variant' in v and '5Value' in v]
    paths = [p for p in folder.glob('test.test*.rcgu.o') if any(
        name == root for name, _, _ in lib['read_object'](p)[0])]
    path, = paths
    return root, path, resolve, shared, prior, sites


def helper(image, address, name, resolve, shared):
    code, fields = resolve(name)
    target = image.body(address)
    masks = [m for m, _ in fields]
    require(len(code) == len(target), 'helper size '+hex(address))
    result = compare(code, target, masks)
    require(result['relocation_qualified'], 'helper '+hex(address))
    edges = []
    for f, (kind, v) in fields:
        off = f['offset']
        addr = image.operand(address, off)
        if kind == 'bytes':
            require(lib['refers'](image, address, off, (kind, v)), 'helper literal')
        elif addr in (0x64e13d8, 0x64e13e0):
            length = 256 if addr == 0x64e13d8 else 16
            require(shared[v] == ('bytes', image.at(SLOTS[addr], length).hex()), 'escape data')
        elif kind == 'data':
            require(addr == 0x64a1a08 and struct.unpack('<QQII', image.at(addr, 24)) ==
                    (0, 53, 224, 1) and image.at(SLOTS[addr], 53).endswith(b'/itoa/src/lib.rs'),
                    'itoa location')
        else:
            token = {0x64df498: '12handle_error', 0x5963650: '11finish_grow',
                     0x64df508: 'memcpy', 0x5963a10: '21do_reserve_and_handle',
                     0x64df520: '24panic_const_add_overflow', 0x64df848: '24panic_const_sub_overflow',
                     0x64df6b8: '9panic_fmt'}[addr]
            require(kind == 'symbol' and token in v, 'nested target')
        edges.append([addr, kind, v.split('.llvm.')[0] if v else None])
    return dict(symbol=name.split('.llvm.')[0], relocations=masks, edges=edges, comparison=result,
                target_body_sha256=digest(target), source_body_sha256=digest(code))


def measure(folder, image):
    root, path, resolve, shared, prior, sites = selected(folder/'4')
    require(prior == (BASE/'RE-005-i3912-vote-mode/bodies.bin').read_bytes() and
            [(f['offset'], f['kind']) for f, (_, v) in sites if v == root] == [(127, 4)]
            and compare(prior, image.body(0x53a6710), [f for f, _ in sites])['relocation_qualified']
            and image.operand(0x53a6710, 127) == A, 'same-build Mode tail')
    code, refs = resolve(root)
    obj = ELFFile(io.BytesIO(path.read_bytes()))
    sym, = obj.get_section_by_name('.symtab').get_symbol_by_name(root)
    require(sym['st_info']['type'] == 'STT_FUNC' and sym['st_value'] == 0 and
            sym['st_size'] == obj.get_section(sym['st_shndx']).data_size == B-A, 'whole symbol')
    masks = [m for m, _ in refs]
    target = image.body(A)
    result = compare(code, target, masks)
    require(image.ends[A] == B and result['relocation_qualified'] and len(masks) == 17, 'body')
    edges, helpers = [], {}
    for m, (kind, value) in refs:
        off = m['offset']
        dest = image.operand(A, off)
        require(m['addend'] == -4 and code[off:off+4] == bytes(4) and m['width'] == 4, 'RELA')
        edge = dict(offset=off, destination=dest)
        edges.append(edge)
        if kind == 'data':
            require(dest == 0x64a8078 and off == 983, 'location')
            edge['site'] = location(obj, root, off, image, dest, SLOTS)
            continue
        require(kind == 'symbol', 'symbol operand')
        edge['symbol'] = value.split('.llvm.')[0]
        if m['kind'] == 9:
            edge['pointee'] = SLOTS[dest]
            if dest == 0x64df508:
                require(value == 'memcpy', 'import')
                continue
            require(dest == 0x64df520 and value.endswith('24panic_const_add_overflow'), 'overflow')
            dest = SLOTS[dest]
        else:
            token = {0x5963a10: '21do_reserve_and_handle', 0x50a3510: '27format_escaped_str_contents',
                     0x50fc010: '4itoa'}[dest]
            require(m['kind'] == 4 and code[off-1] == 0xe8 and token in value, 'direct call')
        if hex(dest) not in helpers:
            helpers[hex(dest)] = helper(image, dest, value, resolve, shared)
        require(helpers[hex(dest)]['symbol'] == edge['symbol'], 'helper reuse')
    require(len(helpers) == 4, 'helper count')
    return dict(start=A, end=B, symbol=root, source_offset=0, source_body_sha256=digest(code),
                target_body_sha256=digest(target), relocations=masks, edges=edges, comparison=result,
                dynamic=SLOTS, helpers=helpers), code, path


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
    require(zero == raw == 0 and (line, col) == (y, x) == (2022, 9), "location coordinates")
    require(file_data[start:start+n].endswith(b"/src/ser.rs")
          and dynamic[address] == 0x449ad3 and length == 59
          and image.at(dynamic[address], length).endswith(b"/serde_json/src/ser.rs"), "serializer file")
    return [line, col]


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
    slots()
    for parent, pc in [(0x53a6710, 0x53a678e), (0x53abbf0, 0x53ac218), (0x53bda70, 0x53be480)]:
        md = mode['capstone']
        decoder = md.Cs(md.CS_ARCH_X86, md.CS_MODE_64)
        ins, = [i for i in decoder.disasm(image.body(parent), parent) if i.address == pc]
        require(ins.mnemonic == 'jmp' and ins.size == 5 and int(ins.op_str, 16) == A, 'inbound')
        print(hex(parent), hex(pc), hex(A))
    row, code, path = measure(args.first, image)
    require(measure(args.repeat, image)[:2] == (row, code), 'repeat')
    print(hex(A), hex(B), row['comparison']['raw_equal_bytes'], 'raw',
          row['comparison']['non_relocation_bytes'], 'fixed, 17 fields')
    frame.unwind(image, path, row['symbol'], A)
    name, _, resolve, _, _, _ = selected(args.first/'8')
    body, _ = resolve(name)
    require(len(body) == 903, 'eight-unit control')
    print('eight units', len(body), digest(body))
    for dest, h in row['helpers'].items():
        c = h['comparison']
        print(dest, c['bytes'], c['raw_equal_bytes'], 'raw', c['non_relocation_bytes'], 'fixed')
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
    w = dict(id='node115-aw-vote-word-532a800', component='foundation', dependency='vendored-crates', target='node115',
             start=A, end=B, label='serde_json pretty newtype variant for a borrowed word', target_body_sha256=digest(raw),
             source_kind='Rust 1.95.0 ThinLTO, outlined serde_json newtype and string contents',
             boundary_basis='Whole STT_FUNC and target FDE, CFI and Mode tail jump',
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
