"""RE-005 #3912. Pretty JSON Mode from the vote writer. Static ELF replay."""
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
A = 0x53a6710
B = 0x53a6863
lib = runpy.run_path(str(BASE/'RE-010-alt-action-serializers/rebuild.py'))
sys.path.insert(0, str(BASE/'RE-005-i3912-settlement-iterator'))
from census import frame
from byte_progress import require, digest, compare
from vaults_registry_i3925 import load, upsert_windows
import capstone

# Parent, transfer, intermediate, key LEA, key, call to Mode.
PATHS = [
    (0x53bf840, 0x53bf9da, 0x51232a0, 0x53bf9bd, 'mmm', 0x51233f0),
    (0x53bf840, 0x53c1db8, 0x511d0c0, 0x53c1d9b, 'kkk', 0x511d210),
    (0x53bda70, 0x53bdb2e, 0x5326790, 0x532688d, 'mmm', 0x53268e5),
    (0x53bda70, 0x53be664, 0x532d990, 0x532da8d, 'kkk', 0x532dae5),
]


def inbound(image):
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    for parent, pc, middle, lea, key, site in PATHS:
        ins = {i.address: i for start in (parent, middle)
               for i in decoder.disasm(image.body(start), start)}
        for at, dest in ((pc, middle), (site, A)):
            i = ins[at]
            require(i.mnemonic == ('jmp' if at == pc and parent == 0x53bda70 else 'call')
                    and i.size == 5 and int(i.op_str, 16) == dest, 'vote path')
        i = ins[lea]
        require(i.mnemonic == 'lea' and 'rip' in i.op_str and i.size == 7, 'key address')
        address = lea + i.size + int.from_bytes(i.bytes[-4:], 'little', signed=True)
        require(image.at(address, 3) == key.encode(), 'vote key')
        print(hex(pc), hex(middle), hex(site), key, hex(address))


def extract(folder):
    defs, shared, roots = {}, {}, []
    for path in sorted(folder.glob('test.*.rcgu.o')):
        functions, data = lib['read_object'](path)
        shared.update(data)
        for name, code, refs in functions:
            if '11vote_action' in name and '4ModeNt' in name and '9serialize' in name and 'PrettyFormatter' in name:
                roots.append((path, name))
            defs.setdefault(name, []).append((path, code, refs))
    (path, root), = roots

    def resolve(name):
        choices = defs[name]
        local = [x for x in choices if x[0] == path]
        (_, code, refs), = local or choices
        return code, refs
    return path, root, resolve, shared


def slots():
    with lib['NODE'].open('rb') as f:
        elf = ELFFile(f)
        table = elf.get_section_by_name('.rela.dyn')
        symbols = elf.get_section(table['sh_link'])
        values = {r['r_offset']: r['r_addend'] if r['r_info_type'] == 8
                  else symbols.get_symbol(r['r_info_sym']).name for r in table.iter_relocations()
                  if r['r_info_type'] in (6, 8) and r['r_offset'] in (0x64df508, 0x64e13d8, 0x64e13e0)}
    require(values == {0x64df508: 'memcpy', 0x64e13d8: 0x946dcc, 0x64e13e0: 0x946ecc}, 'escape slots')
    return values


def measure(folder, image, dynamic):
    path, root, resolve, shared = extract(folder/'wrapped')
    code, refs = resolve(root)
    obj = ELFFile(io.BytesIO(path.read_bytes()))
    sym, = obj.get_section_by_name('.symtab').get_symbol_by_name(root)
    require(sym['st_info']['type'] == 'STT_FUNC' and sym['st_value'] == 0 and
            sym['st_size'] == obj.get_section(sym['st_shndx']).data_size == B-A, 'whole symbol')
    masks = [m for m, _ in refs]
    target = image.body(A)
    result = compare(code, target, masks)
    require(image.ends[A] == B and result['relocation_qualified'] and len(masks) == 11, 'body')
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
                require(dest == 0x92298c and value == [20, 131, 60, 100], 'switch')
                edge['entries'] = value
            else:
                edge['literal'] = bytes.fromhex(value).decode()
            continue
        token, size, n = {0x532a800: ('25serialize_newtype_variant', 884, 993),
                          0x5963a10: ('21do_reserve_and_handle', 298, 142),
                          0x50a3510: ('27format_escaped_str_contents', 552, 552)}[dest]
        require(kind == 'symbol' and m['kind'] == 4 and token in value and
                code[off-1] == (0xe9 if dest == 0x532a800 else 0xe8), 'transfer')
        if dest == 0x532a800:
            require('5Value' in value, 'wrapped integer')
        b, children = resolve(value)
        t = image.body(dest)
        require((len(b), len(t)) == (size, n), 'helper bounds')
        info = dict(symbol=value.split('.llvm.')[0], source_size=size, target_size=n,
                    source_sha256=digest(b), target_sha256=digest(t))
        if size == n:
            info['relocations'] = [f for f, _ in children]
            info['comparison'] = compare(b, t, info['relocations'])
            require(info['comparison']['relocation_qualified'], 'escape')
            info['bindings'] = []
            for f, (k, name) in children:
                addr = image.operand(dest, f['offset'])
                require(k == 'symbol' and f['addend'] == -4, 'escape operand')
                if addr == 0x5963a10:
                    require(f['kind'] == 4 and '21do_reserve_and_handle' in name, 'reserve')
                elif addr == 0x64df508:
                    require(f['kind'] == 9 and name == dynamic[addr], 'memcpy')
                else:
                    length = {0x64e13d8: 256, 0x64e13e0: 16}[addr]
                    require(f['kind'] == 9 and shared[name] ==
                            ('bytes', image.at(dynamic[addr], length).hex()), 'escape data')
                info['bindings'].append([addr, dynamic.get(addr), name.split('.llvm.')[0]])
        require(helpers.setdefault(hex(dest), info) == info, 'consistent helper')
    require([e['literal'] for e in edges if 'literal' in e] == list('etmn')
            and len(helpers) == 3, 'mode literals and transfers')
    return dict(start=A, end=B, symbol=root, source_offset=0, source_body_sha256=digest(code),
                target_body_sha256=digest(target), relocations=masks, edges=edges, comparison=result,
                callers=PATHS, helpers=helpers), code, path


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
    inbound(image)
    dynamic = slots()
    row, code, path = measure(args.first, image, dynamic)
    require(measure(args.repeat, image, dynamic)[:2] == (row, code), 'repeat')
    print(hex(A), hex(B), row['comparison']['raw_equal_bytes'], 'raw',
          row['comparison']['non_relocation_bytes'], 'fixed, 11 fields')
    frame.unwind(image, path, row['symbol'], A)
    for mode, size in [('scalar', 336), ('stock', 120)]:
        _, name, resolve, _ = extract(args.first/mode)
        body, _ = resolve(name)
        require(len(body) == size != B-A, 'control '+mode)
        print(mode, size, digest(body))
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
    w = dict(id='node115-aw-vote-mode-53a6710', component='action-wire', target='node115',
             start=A, end=B, label='VoteGlobalAction Mode pretty JSON Serialize', target_body_sha256=digest(raw),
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
