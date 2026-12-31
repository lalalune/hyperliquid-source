"""RE-005 #3912. Compact JSON Mode from the vote writer. Static ELF replay."""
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
A = 0x53a6400
B = 0x53a6703
lib = runpy.run_path(str(BASE/'RE-010-alt-action-serializers/rebuild.py'))
sys.path.insert(0, str(BASE/'RE-005-i3912-settlement-iterator'))
from census import frame
from byte_progress import require, digest, compare
from vaults_registry_i3925 import load, upsert_windows
import capstone

# Parent, transfer, intermediate, key LEA, key, call to Mode.
PATHS = [
    (0x53affb0, 0x53b014a, 0x5122670, 0x53b012d, 'mmm', 0x512277b),
    (0x53affb0, 0x53b2528, 0x512f150, 0x53b250b, 'kkk', 0x512f25b),
]


def inbound(image):
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    for parent, pc, middle, lea, key, site in PATHS:
        ins = {i.address: i for start in (parent, middle)
               for i in decoder.disasm(image.body(start), start)}
        for at, dest in ((pc, middle), (site, A)):
            i = ins[at]
            require(i.mnemonic == 'call'
                    and i.size == 5 and int(i.op_str, 16) == dest, 'vote path')
        i = ins[lea]
        require(i.mnemonic == 'lea' and 'rip' in i.op_str and i.size == 7, 'key address')
        address = lea + i.size + int.from_bytes(i.bytes[-4:], 'little', signed=True)
        require(image.at(address, 3) == key.encode(), 'vote key')
        print(hex(pc), hex(middle), hex(site), key, hex(address))


def extract(folder):
    defs, shared, roots = {}, {}, []
    for path in sorted((folder/lib['TRIPLE']/'release/deps').glob('indented-*.rcgu.o')):
        if path.read_bytes()[:4] != b'\x7fELF':
            continue
        functions, data = lib['read_object'](path)
        shared.update(data)
        for name, code, refs in functions:
            if '..vote_global..Mode$GT$9serialize17h' in name:
                roots.append((path, name))
            defs.setdefault(name, []).append((path, code, refs))
    (path, root), = roots

    def resolve(name):
        choices = defs[name]
        local = [x for x in choices if x[0] == path]
        (_, code, refs), = local or choices
        return code, refs, (local or choices)[0][0]
    return path, root, resolve, shared


def slots():
    with lib['NODE'].open('rb') as f:
        elf = ELFFile(f)
        table = elf.get_section_by_name('.rela.dyn')
        symbols = elf.get_section(table['sh_link'])
        expected = {0x64df508: 'memcpy', 0x64e13d8: 0x946dcc, 0x64e13e0: 0x946ecc,
                    0x64a1a08: 0x43eb44, 0x64df848: 0x1681e40, 0x64df520: 0x1681da0,
                    0x64df498: 0x141e264}
        values = {r['r_offset']: r['r_addend'] if r['r_info_type'] == 8
                  else symbols.get_symbol(r['r_info_sym']).name for r in table.iter_relocations()
                  if r['r_info_type'] in (6, 8) and r['r_offset'] in expected}
    require(values == expected, 'dynamic slots')
    return values


def check_location(source, name, offset, image, addr, dynamic):
    elf = ELFFile(io.BytesIO(source.read_bytes()))
    symbols = elf.get_section_by_name('.symtab')
    fn, = symbols.get_symbol_by_name(name)
    sec = elf.get_section(fn['st_shndx'])
    field, = [r for r in elf.get_section_by_name('.rela'+sec.name).iter_relocations()
              if r['r_offset'] == fn['st_value'] + offset]
    loc = elf.get_section(symbols.get_symbol(field['r_info_sym'])['st_shndx'])
    ptr, = elf.get_section_by_name('.rela'+loc.name).iter_relocations()
    require(ptr['r_info_type'] == 1 and ptr['r_offset'] == 0, 'file pointer')
    file = symbols.get_symbol(ptr['r_info_sym'])
    start = file['st_value'] + ptr['r_addend']
    zero, n, line, col = struct.unpack('<QQII', loc.data())
    path = elf.get_section(file['st_shndx']).data()[start:start+n]
    require(path.endswith(b'/src/lib.rs') and b'itoa' in path and
            (zero, line, col) == (0, 224, 1) and
            image.at(addr, 24) == struct.pack('<QQII', 0, 53, line, col) and
            image.at(dynamic[addr], 53).endswith(b'/itoa/src/lib.rs'), 'itoa location')
    return 'itoa/src/lib.rs:224:1'


def measure(folder, image, dynamic):
    path, root, resolve, shared = extract(folder)
    code, refs, _ = resolve(root)
    obj = ELFFile(io.BytesIO(path.read_bytes()))
    sym, = obj.get_section_by_name('.symtab').get_symbol_by_name(root)
    require(sym['st_info']['type'] == 'STT_FUNC' and sym['st_value'] == 0 and
            sym['st_size'] == obj.get_section(sym['st_shndx']).data_size == B-A, 'whole symbol')
    masks = [m for m, _ in refs]
    target = image.body(A)
    result = compare(code, target, masks)
    require(image.ends[A] == B and result['relocation_qualified'] and len(masks) == 19, 'body')
    edges, helpers = [], {}
    for m, (kind, value) in refs:
        off = m['offset']
        dest = image.operand(A, off)
        require(m['addend'] == -4 and code[off:off+4] == bytes(4) and m['width'] == 4, 'RELA')
        edge = dict(offset=off, destination=dest)
        edges.append(edge)
        if kind in ('table', 'bytes'):
            require(m['kind'] == 2 and lib['refers'](image, A, off, (kind, value)), 'constant')
            if kind == 'table':
                require(dest == 0x92297c and value == [28, 347, 71, 114], 'switch')
                edge['entries'] = value
            else:
                edge['literal'] = bytes.fromhex(value).decode()
            continue
        if m['kind'] == 9:
            require(kind == 'symbol' and dest == 0x64df508 and value == dynamic[dest], 'memcpy')
            edge['symbol'] = value
            continue
        token, size = {0x50fc010: ('u64$GT$5write', 322),
                       0x5963a10: ('21do_reserve_and_handle', 142),
                       0x50a3510: ('13escape_string', 552)}[dest]
        require(kind == 'symbol' and m['kind'] == 4 and token in value and
                code[off-1] == 0xe8, 'transfer')
        b, children, source = resolve(value)
        t = image.body(dest)
        require(len(b) == len(t) == size, 'helper bounds')
        fields = [f for f, _ in children]
        info = dict(symbol=lib['short'](value), source_size=size, target_size=size,
                    source_sha256=digest(b), target_sha256=digest(t), relocations=fields,
                    comparison=compare(b, t, fields), bindings=[])
        require(info['comparison']['relocation_qualified'], 'helper')
        for f, (k, name) in children:
            addr = image.operand(dest, f['offset'])
            require(f['addend'] == -4 and f['width'] == 4, 'helper operand')
            if addr in (0x5963a10, 0x5963650):
                label = '21do_reserve_and_handle' if addr == 0x5963a10 else '11finish_grow'
                require(k == 'symbol' and f['kind'] == 4 and label in name, 'allocation')
            elif addr in (0x64e13d8, 0x64e13e0):
                length = {0x64e13d8: 256, 0x64e13e0: 16}[addr]
                require(k == 'symbol' and f['kind'] == 9 and shared[name] ==
                        ('bytes', image.at(dynamic[addr], length).hex()), 'escape data')
            elif addr == 0x91b2fc:
                require(k == 'bytes' and f['kind'] == 2 and
                        lib['refers'](image, dest, f['offset'], (k, name)) and
                        bytes.fromhex(name) == b''.join(b'%02d' % i for i in range(100)), 'digit pairs')
            elif addr == 0x64a1a08:
                require(k == 'data' and f['kind'] == 2, 'itoa location')
                name = check_location(source, value, f['offset'], image, addr, dynamic)
            else:
                suffix = {0x64df508: 'memcpy', 0x64df498: '12handle_error',
                          0x64df520: '24panic_const_add_overflow',
                          0x64df848: '24panic_const_sub_overflow'}[addr]
                require(k == 'symbol' and f['kind'] == 9 and name.endswith(suffix), 'GOT')
            info['bindings'].append([addr, dynamic.get(addr), lib['short'](name)])
        require(helpers.setdefault(hex(dest), info) == info, 'consistent helper')
    require([e['literal'] for e in edges if 'literal' in e] == list('etmn')
            and len(helpers) == 3, 'mode literals and transfers')
    return dict(start=A, end=B, symbol=lib['short'](root), source_offset=0, source_body_sha256=digest(code),
                target_body_sha256=digest(target), relocations=masks, edges=edges, comparison=result,
                callers=PATHS, helpers=helpers), code, path


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('first', type=Path)
    parser.add_argument('repeat', type=Path)
    parser.add_argument('control', type=Path)
    group = parser.add_mutually_exclusive_group()
    group.add_argument('--record', action='store_true')
    group.add_argument('--register', action='store_true')
    args = parser.parse_args()
    image = lib['Image'](lib['NODE'].read_bytes())
    require(digest(image.data) == lib['SHA'] and args.first.resolve() != args.repeat.resolve(), 'inputs')
    print('Linux x86-64 node #115', lib['SHA'])
    inbound(image)
    dynamic = slots()
    row, code, path = measure(args.first, image, dynamic)
    require(measure(args.repeat, image, dynamic)[:2] == (row, code), 'repeat')
    print(hex(A), hex(B), row['comparison']['raw_equal_bytes'], 'raw',
          row['comparison']['non_relocation_bytes'], 'fixed, 19 fields')
    frame.unwind(image, path, extract(args.first)[1], A)
    _, name, resolve, _ = extract(args.control)
    body, _, _ = resolve(name)
    require(len(body) == 765 != B-A, 'default inline control')
    print('control', len(body), digest(body))
    for dest, h in row['helpers'].items():
        print(dest, h['source_size'], h['target_size'], 'qualified' if 'comparison' in h else 'extent mismatch')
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
    w = dict(id='node115-aw-vote-mode-compact-53a6400', component='action-wire', target='node115',
             start=A, end=B, label='VoteGlobalAction Mode compact JSON Serialize', target_body_sha256=digest(raw),
             source_kind='Rust 1.95.0 ThinLTO, outlined serde_json string contents',
             boundary_basis='Whole STT_FUNC and target FDE, CFI and 4 case offsets',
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
