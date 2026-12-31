"""Compare the missing-epoch cleanup directly inside a five-tracker #115 build."""
import argparse
import io
import json
import shutil
import struct
import subprocess
import tempfile
from pathlib import Path

import capstone
from elftools.elf.elffile import ELFFile

from compare import HERE, ROOT, Image, digest, reject, require, resume, v
from replay import checked, decoder
from verify import validate

MODEL = HERE.parent / 'RE-005-node115-error-drop-glue/candidate'
TRACKERS = HERE.parent / 'RE-011-i3917-bridge-signature-trackers/probe'
COUNTS = HERE.parent / 'RE-010-i3917-bridge-outstanding-counts'
OUTER, IO, INNER = 0x36dae30, 0x36db3e0, 0x36dfe60
FREE, RESUME = 0x64df4a0, 0x63f0a50
TABLES = {0x79b9c0: 156, 0x79bc30: 26, 0x79bd28: 7, 0x79bc98: 36}
CALLERS = {0x368acd0: 0x368addc, 0x368b9d0: 0x368babc, 0x368c5b0: 0x368c69c,
           0x368d380: 0x368d4ec, 0x368e2e0: 0x368e3cc}
EDGES = {OUTER: [0x79b9c0, 0x79bc30, FREE, FREE, IO, FREE, 0x79bd28, IO,
                 0x79bc98, IO, INNER, FREE, FREE, INNER, FREE, RESUME],
         IO: [FREE] * 4 + [RESUME], INNER: [FREE] * 3 + [RESUME]}
DIS = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)


def prepare(path):
    """Compose the licensed probes without modifying either source tree."""
    shutil.copytree(MODEL, path, ignore=shutil.ignore_patterns('target'))
    base = (TRACKERS/'base/src/lib.rs').read_text()
    base = base[:base.index('fn add(a: usize, b: usize)')] + (COUNTS/'add.rs').read_text()
    base += (HERE.parent/'RE-011-i3917-bridge-withdrawal-count/tree_next.rs').read_text()
    base = base.replace('Self::Large(rows) => rows.next(),', 'Self::Large(rows) => tree_next(rows),')
    base = base.replace('    #[inline]\n    fn next(', '    fn next(')
    (path/'base.rs').write_text(base)
    s = (TRACKERS/'src/main.rs').read_text()
    start = s.index('pub mod tally {')
    s = s[:start] + (COUNTS/'tally.rs').read_text() + s[s.index('#[derive(', start):]
    final = (HERE.parent/'RE-010-i3917-bridge-finalized-count/finalized.rs').read_text()
    s = s.replace('fn main() {', final + '\nfn main() {\n    black_box(a368c5b0 as *const ());')
    lib = (MODEL/'src/lib.rs').read_text()
    s = (s[:s.index('use std::alloc')] + 'use std::collections::BTreeSet;\nuse std::hint::black_box;\n'
         + lib[lib.index('mod galloc'):lib.index('include!')] + s[s.index('pub mod signer'):])
    s = s[:s.index('    #[repr(u16)]')] + '    include!("tags.rs");\n' + s[s.index('    impl Sets {'):]
    (path/'src/main.rs').write_text(s.replace('Failure::MissingEpoch', 'Failure::E155'))
    tags = (MODEL/'src/tags.rs').read_text()
    (path/'src/tags.rs').write_text(tags.replace('pub enum Error {', 'pub enum Failure {'))


def build(path):
    prepare(path)
    subprocess.run(['rustc', '+1.95.0', '--crate-type=rlib', '--crate-name=base', '--edition=2024',
                    '-Copt-level=3', '-Coverflow-checks=yes', '-Cembed-bitcode=yes', 'base.rs'],
                   cwd=path, check=True)
    subprocess.run(['cargo', '+1.95.0', 'rustc', '-j4', '--offline', '--locked', '--release',
                    '--bin', 'node115_error_drop', '--', '--extern', 'base=libbase.rlib',
                    '-Clink-arg=-Wl,--emit-relocs', '-Cllvm-args=-memssa-check-limit=40'],
                   cwd=path, check=True)
    return (path/'target/release/node115_error_drop').read_bytes()



def destination(code, pc, off):
    return pc + off + 4 + struct.unpack_from('<i', code, off)[0]


def table(raw, start, pc, starts):
    offsets = [start + x - pc for x, in struct.iter_unpack('<i', raw)]
    require(all(o in starts for o in offsets), 'table destination')
    return offsets


def compare_table(raw, start, pc, starts, expected):
    require(table(raw, start, pc, starts) == expected, 'jump-table drift')


def metadata(image, addr, size):
    row = dict(image.frames[addr])
    require(row['end'] == addr + size, 'FDE length')
    c = row['cie']
    common, frame = image.block(c), image.block(row['fde'])
    require(len(common) == 32 and common[8:14] == b'\x01zPLR\0'
            and common[17:19] == b'\x07\x9b' and common[23:25] == b'\x1b\x1b'
            and frame[16] == 4, 'zPLR')
    slot = c + 19 + struct.unpack_from('<i', common, 19)[0]
    personality = int(image.dynamic[slot], 16)
    if image.node:
        require((slot, personality) == (0x64efa28, 0x5cad7b0), 'personality')
    else:
        require(image.symbols[personality][0] == 'rust_eh_personality', 'personality')
    code = list(DIS.disasm(image.read(addr, size), 0))
    require(code[-1].address + code[-1].size == size, 'decoding')
    starts = {i.address for i in code}
    lsda = row['lsda']
    data, sites = decoder(image.read(lsda, image.next_table[lsda]-lsda), size, starts | {size})
    indirect = [[i.address, i.mnemonic, i.op_str] for i in code
                if i.mnemonic in ('jmp', 'call') and not i.op_str.startswith('0x') and 'rip' not in i.op_str]
    row.update(slot=slot, personality=personality, common=common.hex(), frame=frame.hex(),
               exception=data.hex(), sites=sites, indirect=indirect)
    return row, starts


def check_frame(left, right):
    for key in ('frame', 'common'):
        require(checked(left, key, bytes.fromhex(left[key])) ==
                checked(right, key, bytes.fromhex(right[key])), 'frame drift')
    require(left['exception'] == right['exception'], 'LSDA drift')


def tag_path(code, pc, drop):
    decoded = list(DIS.disasm(code, pc))
    i, = [j for j, ins in enumerate(decoded) if ins.mnemonic == 'call' and ins.op_str == hex(drop)]
    store, lea, call = decoded[i-2:i+1]
    require(store.mnemonic == 'mov' and store.op_str.startswith('word ptr [rsp + ')
            and store.op_str.endswith('], 0x9b'), 'tag 155')
    address = store.op_str[9:].split(',')[0]
    require(lea.mnemonic == 'lea' and lea.op_str == 'rdi, '+address, 'tag pointer')
    require(not any(k.mnemonic.startswith('j') and k.op_str in (hex(lea.address), hex(call.address))
                    for k in decoded), 'branch past store')
    return dict(start=pc, end=pc+len(code), tag=store.address, slot=address, call=call.address,
                bytes=code[store.address-pc:call.address+5-pc].hex())


def relocs(elf, name):
    section = elf.get_section_by_name('.rela.'+name)
    symbols = elf.get_section(section['sh_link'])
    result = {}
    for r in section.iter_relocations():
        loc = r['r_offset']
        require(loc not in result, 'duplicate relocation')
        result[loc] = (r['r_info_type'], r['r_addend'], r['r_info_sym'])
    return result, symbols


def pc_rela(rows, syms, place, value, kind):
    typ, add, idx = rows[place]
    sym = syms.get_symbol(idx)
    require(typ == kind and sym['st_value'] + add - place == value, 'PC-relative RELA')
    return add


def inspect(node, data):
    probe = Image(data, False)
    elf, original = ELFFile(io.BytesIO(data)), ELFFile(io.BytesIO(node.data))
    text, syms = relocs(elf, 'text')
    rodata, rsyms = relocs(elf, 'rodata')
    dest, paths = {}, []
    for va, site in CALLERS.items():
        at, = [k for k, (s, _) in probe.symbols.items() if s == f'a{va:x}']
        n, m = node.frames[va]['end']-va, probe.symbols[at][1]
        require(probe.frames[at]['end'] == at+m, 'caller FDE')
        x, y = node.read(va, n), probe.read(at, m)
        left = tag_path(x, va, OUTER)
        require(left['call'] == site, 'node site')
        calls = [int(i.op_str, 16) for i in DIS.disasm(y, at)
                 if i.mnemonic == 'call' and i.op_str.startswith('0x')]
        drop, = [a for a in calls if 'sets..Failure' in probe.symbols.get(a, ('',))[0]]
        require(dest.setdefault(OUTER, drop) == drop, 'multiple drop bodies')
        right = tag_path(y, at, drop)
        loc = right['call'] + 1
        right['addend'] = pc_rela(text, syms, loc, drop-loc-4, 4)
        for code, pc, info, d in ((x, va, left, OUTER), (y, at, right, drop)):
            for off in (info['tag']+5, info['call']-1):
                bad = bytearray(code)
                bad[off-pc] ^= 1
                reject(tag_path, bytes(bad), pc, d)
        paths.append(dict(node=left, probe=right))
    for va, suffix in [(IO, 'std..io..error..Error$GT$'), (INNER, 'sets..tm..T$GT$')]:
        dest[va], = [a for a, (s, _) in probe.symbols.items() if 'drop_in_place' in s and s.endswith(suffix)]
    blob = b''
    records, tables = [], []
    for va, edges in EDGES.items():
        at = dest[va]
        symbol, size = probe.symbols[at]
        left, starts = metadata(node, va, size)
        right, other = metadata(probe, at, size)
        check_frame(left, right)
        require(starts == other, 'instruction boundaries')
        for key in ('common', 'frame', 'exception'):
            bad = bytearray.fromhex(right[key])
            bad[-1] ^= 1
            reject(check_frame, left, dict(right, **{key: bad.hex()}))
        x, y = node.read(va, size), probe.read(at, size)
        fields = []
        positions = sorted(p for p in text if at <= p < at+size)
        for p, expected in zip(positions, edges, strict=True):
            o = p-at
            t, a = destination(x, va, o), destination(y, at, o)
            require(t == expected, 'node edge')
            kind, add, idx = text[p]
            sym = syms.get_symbol(idx)
            if t in TABLES:
                pc_rela(text, syms, p, a-p-4, 2)
                length = 4*TABLES[t]
                raw, linked = node.read(t, length), probe.read(a, length)
                offsets = table(raw, t, va, starts)
                compare_table(linked, a, at, starts, offsets)
                for k in range(0, length, 4):
                    pc_rela(rodata, rsyms, a+k, struct.unpack_from('<i', linked, k)[0], 2)
                    bad = bytearray(linked)
                    bad[k] ^= 1
                    reject(compare_table, bad, a, at, starts, offsets)
                tables.append(dict(node=t, probe=a, raw=raw.hex(), linked=linked.hex(), offsets=offsets))
            elif t == FREE:
                require((kind, add, sym.name) == (9, -4, '_rjem_sdallocx')
                        and node.dynamic[t] == '0x635de30'
                        and probe.symbols[int(probe.dynamic[a], 16)][0] == sym.name, 'allocator')
            elif t == RESUME:
                require((kind, add, sym.name) == (4, -4, '_Unwind_Resume'), 'unwind')
                resume(original, node.read, t)
                resume(elf, probe.read, a)
            else:
                pc_rela(text, syms, p, a-p-4, 4)
                require(a == dest[t], 'callee')
            fields.append(dict(offset=o, width=4, kind=kind, addend=add, symbol=sym.name,
                               target_va=t, probe_va=a))
        comparison = validate(y, x, at, va, fields)
        for k in range(size):
            bad = bytearray(y)
            bad[k] ^= 1
            reject(validate, bad, x, at, va, fields)
        for k in range(len(fields)):
            reject(validate, y, x, at, va, fields[:k]+fields[k+1:])
        reject(validate, y[:-1], x, at, va, fields)
        records.append(dict(node=left, probe=right, symbol=symbol, target_sha256=digest(x),
                            linked_sha256=digest(y), offset=len(blob), relocations=fields,
                            comparison=comparison))
        blob += y
    # MOVZX u16, signed upper check, ADD -61, unsigned upper check.
    # The outer body already agrees at every non-RELA byte.
    ops = [(i.mnemonic, i.op_str) for i in DIS.disasm(node.read(OUTER, 29), OUTER)]
    require(ops[3:5] == [('movzx', 'eax, word ptr [rdi]'), ('cmp', 'eax, 0xef')]
            and ops[5:] == [('jg', '0x36dae6b'), ('add', 'eax, -0x3d'), ('cmp', 'eax, 0x9b'),
                            ('ja', '0x36dafea')], 'low tag bounds')
    routes = {tag: OUTER + tables[0]['offsets'][tag-61] for tag in (61, 62, 155, 216)}
    require(routes == {61: 0x36daef5, 62: 0x36daf09, 155: 0x36dafea, 216: 0x36dafba}, 'dispatch')
    epilogue = [(i.mnemonic, i.op_str) for i in DIS.disasm(node.read(routes[155], 6), routes[155])]
    require(epilogue == [('pop', 'rbx'), ('pop', 'r14'), ('pop', 'r15'), ('ret', '')], 'no payload')
    tables[0]['tag_checks'] = routes
    return blob, dict(target_sha256=v.SHA, paths=paths, records=records, tables=tables)



def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    target = (ROOT/'artifacts/node/115/hl-node').read_bytes()
    require(digest(target) == v.SHA, 'target digest')
    node = Image(target, True)
    print('RE-010 #3917 Linux x86-64 node #115', v.SHA)
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as directory:
        first, second = [inspect(node, build(Path(directory)/run)) for run in ('a', 'b')]
    require(first == second, 'rebuild drift')
    blob, report = first
    for name, data in [('cleanup.bin', blob), ('cleanup.json', (json.dumps(report, indent=1, sort_keys=True)+'\n').encode())]:
        file = HERE/name
        if args.write:
            file.write_bytes(data)
        require(file.read_bytes() == data, 'evidence drift '+name)
    print('Two identical comparisons. Five tag 155 call paths. Tracker sizes, node / probe')
    for pair in report['paths']:
        x, y = pair['node'], pair['probe']
        print(hex(x['start']), x['end']-x['start'], y['end']-y['start'], x['slot'], y['slot'])
    for r in report['records']:
        c = r['comparison']
        print(hex(r['node']['start']), c['raw_equal_bytes'], '/', c['bytes'], 'raw equal,',
              c['non_relocation_bytes'], 'equal outside', len(r['relocations']), 'RELA')
    print('Rejected 1274 text flips, 25 omissions, 3 truncations, 225 table flips,')
    print('9 unwind changes and 20 tag or address changes. No new window.')


if __name__ == '__main__':
    main()
