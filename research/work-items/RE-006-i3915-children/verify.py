"""RE-006 #3915. Static reconstruction of the child collector and its callback."""
import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile

import capstone
import elftools
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PATH = HERE.relative_to(ROOT).as_posix()
sys.path.insert(0, str(ROOT / 'tools'))
import byte_progress
import fde_extents

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
NODE = 'artifacts/node/115/hl-node'
PREFIX = 'node115-book-children-'
VENDOR = '/home/ubuntu/hl/code_Mainnet/z_vendor'
COLLECT, LOOKUP = 0x5b83370, 0x5944560
# VA, object name fragment, STT_FUNC length, ordered relocation roles.
SPECS = {
    COLLECT: ('SpecFromIterNested', 532,
              'callback alloc memcpy callback reserve memcpy error row abort row vector resume abort'),
    LOOKUP: ('8call_mut17h', 837, 'memcmp users orders index secondary regular memcpy location bounds'),
    0x57f7bd0: ('binary_search_by', 455, 'memcmp memcmp memcmp memcmp memcmp'),
    0x57fbf50: ('binary_search_by', 308, ''),
    0x4ef4010: ('get_index_of', 319,
                'location overflow location overflow location bounds location overflow'),
    0x5b1e430: ('drop_in_place$LT$state..Row', 297,
                'free free row free free row resume free free resume abort'),
    0x5b24900: ('drop_in_place$LT$alloc..vec..Vec$LT$state..Row', 194,
                'row free row free resume abort'),
}
DIRECT = {
    'callback': ('8call_mut17h', LOOKUP), 'users': ('binary_search_by', 0x57f7bd0),
    'orders': ('binary_search_by', 0x57fbf50), 'index': ('get_index_of', 0x4ef4010),
    'regular': ('7regular17h', 0x58eb380), 'secondary': ('9secondary17h', 0x58eeb20),
    'row': (SPECS[0x5b1e430][0], 0x5b1e430), 'vector': (SPECS[0x5b24900][0], 0x5b24900),
    'reserve': ('do_reserve_and_handle', 0x5963a10), 'resume': ('_Unwind_Resume', 0x63f0a50),
}
SLOTS = {
    'free': ('_rjem_sdallocx', 0x635de30), 'alloc': ('_rjem_malloc', 0x6355830),
    'error': ('handle_error', 0x141e264), 'bounds': ('panic_bounds_check', 0x1680cbf),
    'overflow': ('panic_const_add_overflow', 0x1681da0), 'abort': ('panic_in_cleanup', 0x1680cab),
}


def check(ok, why):
    if not ok:
        raise ValueError(why)


def sha(b):
    return hashlib.sha256(b).hexdigest()


def u32(b, i):
    return struct.unpack_from('<I', b, i)[0]


def run_build(tmp, threshold):
    vendor = ROOT / 'src'
    flags = [f'-Cllvm-args=-inline-threshold={threshold}']
    for base, dest in [('release/vendor/indexmap-2.10.0', 'indexmap'),
                       ('reserve/vendor/hashbrown-0.15.2', 'hashbrown-0.15.2')]:
        flags.append(f'--remap-path-prefix={vendor}/node115-risk-spot-hold-{base}={VENDOR}/{dest}')
    subprocess.run(['cargo', '+1.95.0', 'rustc', '-j4', '--offline', '--locked', '--release',
                    '--lib', '--target-dir', str(tmp), '--', '-Csave-temps', '-Crelocation-model=pie'],
                   cwd=HERE, check=True, env=dict(os.environ, RUSTFLAGS=' '.join(flags)))


def frame_parts(o, idx):
    eh = o.get_section_by_name('.eh_frame').data()
    rel = o.get_section_by_name('.rela.eh_frame')
    syms = o.get_section(rel['sh_link'])
    links = {r['r_offset']: syms.get_symbol(r['r_info_sym']) for r in rel.iter_relocations()
             if r['r_info_type'] == 2 and r['r_addend'] == 0}
    pc, = [i for i, s in links.items() if s['st_shndx'] == idx]
    start = pc - 8
    c = pc - 4 - u32(eh, pc-4)
    cie = eh[c:c+4+u32(eh, c)]
    fde = eh[start:start+4+u32(eh, start)]
    check(u32(fde, 8) == links[pc]['st_value'] == 0, 'object PC')
    if len(cie) == 24:
        check(fde[16] == 0, 'unexpected augmentation')
        return cie, fde, b''
    table = o.get_section(links[pc+9]['st_shndx'])
    check(len(cie) == 32 and fde[16] == 4 and links[c+19].name == 'DW.ref.rust_eh_personality'
          and u32(cie, 19) == u32(fde, 17) == links[pc+9]['st_value'] == 0
          and table.name == '.gcc_except_table'+o.get_section(idx).name[5:]
          and o.get_section_by_name('.rela'+table.name) is None, 'object LSDA')
    return cie, fde, table.data()


def source_location(objects, o, sym):
    if sym['st_shndx'] == 'SHN_UNDEF':
        (o, sym), = [(e, s) for e in objects
                     for s in e.get_section_by_name('.symtab').get_symbol_by_name(sym.name) or []
                     if s['st_shndx'] != 'SHN_UNDEF']
    sec = o.get_section(sym['st_shndx'])
    check(sym['st_value'] == 0 and sec.data_size == 24, 'location size')
    rel = o.get_section_by_name('.rela'+sec.name)
    r, = rel.iter_relocations()
    check(r['r_info_type'] == 1 and r['r_offset'] == 0, 'filename pointer')
    path = o.get_section(rel['sh_link']).get_symbol(r['r_info_sym'])
    i = path['st_value'] + r['r_addend']
    n, line, col = struct.unpack_from('<QII', sec.data(), 8)
    return o.get_section(path['st_shndx']).data()[i:i+n].decode(), line, col


def extract(tmp, threshold):
    objects = [ELFFile(io.BytesIO(p.read_bytes())) for p in tmp.glob('release/deps/state-*.rcgu.o')
               if '.state.' in p.name or '.hl_i3908_b11_one-' in p.name]
    found = {}
    for o in objects:
        syms = o.get_section_by_name('.symtab')
        for s in syms.iter_symbols():
            if s['st_info']['type'] != 'STT_FUNC':
                continue
            for a, (frag, n, _) in SPECS.items():
                if (a == COLLECT) != (threshold == 80) or frag not in s.name or s['st_size'] != n:
                    continue
                idx = s['st_shndx']
                sec = o.get_section(idx)
                check(a not in found and s['st_value'] == 0 and sec.data_size == n
                      and sec.name == '.text.'+s.name, 'function boundary')
                rel = o.get_section_by_name('.rela'+sec.name)
                rows = []
                if rel:
                    check(rel['sh_info'] == idx, 'RELA target')
                    for r in rel.iter_relocations():
                        z = syms.get_symbol(r['r_info_sym'])
                        k = r['r_info_type']
                        loc = source_location(objects, o, z) if k == 2 else None
                        rows.append(dict(offset=r['r_offset'], kind=k, width=4, addend=r['r_addend'],
                                         symbol=z.name, location=loc))
                found[a] = (s.name, sec.data(), rows, *frame_parts(o, idx))
    check(set(found) == {a for a in SPECS if (a == COLLECT) == (threshold == 80)}, 'incomplete build')
    return found


def build():
    out = {}
    for threshold in (80, 225):
        with tempfile.TemporaryDirectory(dir=ROOT/'work') as tmp:
            run_build(Path(tmp), threshold)
            out.update(extract(Path(tmp), threshold))
    return out


def linked_frame(cie, frame, entry, personality):
    c, f, a = (entry[k] for k in ('cie', 'fde', 'start'))
    head, record = bytearray(cie), bytearray(frame)
    struct.pack_into('<Ii', record, 4, f+4-c, a-(f+8))
    if entry['lsda']:
        struct.pack_into('<i', head, 19, personality-(c+19))
        struct.pack_into('<i', record, 17, entry['lsda']-(f+17))
    return bytes(head), bytes(record)


def stable(name):
    # Cargo includes absolute remap flags in symbol hashes. Compare the exact names
    # across fresh builds, normalize only the display names in the archived JSON.
    name = re.sub(r'\.llvm\.\d+$', '', name)
    name = re.sub(r'17h[0-9a-f]{16}E$', '', name)
    return re.sub(r'anon\.[0-9a-f]{32}', 'anon', name)


def place(a, raw, rows, bindings, *, twin=False):
    check(len(raw) == SPECS[a][1] and len(rows) == len(bindings), 'extent/RELA count')
    if twin:
        check(a == 0x5b24900, 'unexpected twin')
        a = 0x5956600
    blob = bytearray(raw)
    for r, (role, kind, dest) in zip(rows, bindings, strict=True):
        i = r['offset']
        check(r['kind'] == kind and r['addend'] == -4 and r['width'] == 4
              and i >= 2 and blob[i:i+4] == bytes(4), 'field')
        opcodes = {4: ('e8',), 9: ('ff15', 'ff25', '8b35'), 2: ('8d05', '8d3d', '8d0d')}
        check(any(raw[:i].endswith(bytes.fromhex(op)) for op in opcodes[kind]), 'opcode '+role)
        struct.pack_into('<i', blob, i, dest-4-(a+i))
    return bytes(blob)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    data = (ROOT/NODE).read_bytes()
    check(sha(data) == SHA, 'node digest')
    elf = ELFFile(io.BytesIO(data))
    records = fde_extents.eh_frame_records(data)[1]
    entries = {r['start']: r for r in records}
    print(HERE.name, SHA, sys.version.split()[0], capstone.__version__, elftools.__version__)
    print(subprocess.check_output(['rustc', '+1.95.0', '-vV'], text=True).strip())
    objects = build()
    check(objects == build(), 'two fresh builds disagree')

    def read(sec, a, n):
        s = elf.get_section_by_name(sec)
        i = a-s['sh_addr']
        check(0 <= i <= s['sh_size']-n, 'section bounds')
        off = s['sh_offset']+i
        return data[off:off+n]

    def body(a):
        return read('.text', a, entries[a]['end']-a)

    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    def decoded(a):
        return {va: (op, args) for va, _, op, args in cs.disasm_lite(body(a), a)}

    builder = decoded(0x58eb380)
    check(decoded(0x58e1400)[0x58e1b0c] == ('call', '0x58eb380')
          and builder[0x58eb6e8] == ('call', hex(COLLECT))
          and builder[0x58eb7a0] == ('movups', 'xmmword ptr [rbx + 0x30], xmm1')
          and builder[0x58eb876] == ('movlps', 'qword ptr [rbx + 0xa8], xmm0'), 'recursive builder')
    print('builder', sha(body(0x58eb380)), 'writes +0x30 and +0xa8, calls collector')
    rel = elf.get_section_by_name('.rela.dyn')
    syms = elf.get_section(rel['sh_link'])
    relative = {r['r_offset']: r['r_addend'] for r in rel.iter_relocations() if r['r_info_type'] == 8}
    got = elf.get_section_by_name('.got')
    imports = {syms.get_symbol(r['r_info_sym']).name: r['r_offset']
               for r in rel.iter_relocations() if r['r_info_type'] == 6}
    slots = {}
    for role, (frag, target) in SLOTS.items():
        slot, = [va for va, d in relative.items() if d == target
                 and got['sh_addr'] <= va < got['sh_addr'] + got['sh_size']]
        check(target in entries, 'missing slot FDE')
        slots[role] = frag, slot
    personality, = [va for va, d in relative.items() if d == 0x5cad7b0]
    check(sha(body(0x5cad7b0)) == 'fc2600274388c9ee5a7c1aec72fae9aebbb6dffb18ee91059e8b3679ec92d677',
          'personality')
    plt = elf.get_section_by_name('.rela.plt')
    syms = elf.get_section(plt['sh_link'])
    jump, = [r['r_offset'] for r in plt.iter_relocations() if r['r_info_type'] == 7
             and syms.get_symbol(r['r_info_sym']).name == '_Unwind_Resume']
    stub = DIRECT['resume'][1]
    check(read('.plt', stub, 6) == b'\xff\x25'+struct.pack('<i', jump-stub-6), 'unwind PLT')
    locations = {}
    for va in (0x649e918, 0x649e948, 0x649eb08, 0x649eb20, 0x649eb38):
        n, line, col = struct.unpack('<QII', read('.data.rel.ro', va+8, 16))
        filename = read('.rodata', relative[va], n).decode()
        locations[filename, line, col] = va
    check(len(locations) == 5, 'panic sites')
    print('five panic Locations', sorted((hex(v), *k) for k, v in locations.items()))

    def binding(r, role):
        if role == 'location':
            return role, 2, locations[r['location']]
        if role in DIRECT:
            frag, dest = DIRECT[role]
            check(role == 'resume' or dest in entries, 'direct FDE')
            kind = 4
        else:
            frag, dest = slots[role] if role in slots else (role, imports[role])
            kind = 9
        check(frag in r['symbol'], 'symbol '+role)
        # These references originate in the same build as their definitions.
        if role in ('users', 'orders', 'index', 'row') and r['symbol'] in symbols:
            check(symbols[r['symbol']] == dest, 'wrong specialization')
        return role, kind, dest

    symbols = {s[0]: a for a, s in objects.items()}
    out, raw_all = bytearray(), bytearray()
    windows, results = [], []
    for a, (_, n, names) in SPECS.items():
        symbol, raw, rows, cie, frame, table = objects[a]
        target = body(a)
        check(len(target) == u32(frame, 12) == n and sum(r['start'] == a for r in records) == 1,
              'FDE extent')
        bindings = [binding(r, role) for r, role in zip(rows, names.split(), strict=True)]
        if a == LOOKUP:
            for i in (1, 2, 3):
                check(symbols[rows[i]['symbol']] == bindings[i][2], 'lookup link')
        placed = place(a, raw, rows, bindings)
        check(placed == target, f'placed {a:#x}')
        stats = byte_progress.compare(raw, target, rows)
        check(not stats['non_relocation_difference_offsets'], 'non-RELA mismatch')
        entry = entries[a]
        head, fde = linked_frame(cie, frame, entry, personality)
        f = entry['fde']
        linked = read('.eh_frame', f, 4+u32(read('.eh_frame', f, 4), 0))
        pad = 4 if a == 0x4ef4010 else 0
        check(len(fde) == len(linked)+pad and fde[4:] == linked[4:]+bytes(pad)
              and head == read('.eh_frame', entry['cie'], len(head)), 'frame '+hex(a))
        check(bool(table) == bool(entry['lsda']) and
              (not table or table == read('.gcc_except_table', entry['lsda'], len(table))), 'LSDA')
        controls = 0
        for i in range(n):
            bad = bytearray(raw)
            bad[i] ^= 1
            try:
                result = place(a, bad, rows, bindings)
            except ValueError:
                pass
            else:
                check(result != target, 'object flip')
            controls += 1
        for i, (role, k, dest) in enumerate(bindings):
            bad = list(bindings)
            bad[i] = role, k, dest+8
            check(place(a, raw, rows, bad) != target, 'destination shift')
            controls += 1
        for i, r in enumerate(rows):
            bad = list(rows)
            bad[i] = dict(r, kind=0)
            try:
                place(a, raw, bad, bindings)
            except ValueError:
                controls += 1
            else:
                raise ValueError('changed RELA type')
        for b, r in [(raw[:-1], rows), (raw, rows+[{}])]:
            try:
                place(a, b, r, bindings)
            except ValueError:
                controls += 1
            else:
                raise ValueError('accepted malformed input')
        for field in ('cie', 'start', 'fde') + (('lsda',) if table else ()):
            bad = dict(entry)
            bad[field] += 8
            check(linked_frame(cie, frame, bad, personality) != (head, fde), 'unwind shift')
            controls += 1
        if table:
            bad = bytearray(table)
            bad[4] ^= 1
            check(bad != read('.gcc_except_table', entry['lsda'], len(table)), 'LSDA flip')
            controls += 1
        print(hex(a), 'raw', stats['raw_equal_bytes'], '/', n, 'RELA', len(rows),
              'placed', sha(placed), 'frame', len(linked), 'LSDA', len(table), 'controls', controls)
        offset = len(out)
        out.extend(placed)
        raw_all.extend(raw)
        results.append(dict(entry=entry, symbol=stable(symbol), offset=offset, controls=controls,
                            raw_sha256=sha(raw), placed_sha256=sha(placed), stats=stats,
                            relocations=[dict(r, symbol=stable(r['symbol']), role=v[0], dest=hex(v[2]))
                                         for r, v in zip(rows, bindings)],
                            raw_differences=[(i, x, y) for i, (x, y) in enumerate(zip(raw, target)) if x != y],
                            cie=head.hex(), object_fde=frame.hex(), placed_fde=fde.hex(),
                            target_fde=linked.hex(), lsda=table.hex()))
        if a in (COLLECT, LOOKUP):
            role = 'Vec collection' if a == COLLECT else 'mapped and slab lookup'
            windows.append(dict(id=PREFIX+f'{a:x}', target='node115', component='orderbook',
                                label=f'Removed-order children {role} ({a:#x})', start=a, end=a+n,
                                target_body_sha256=sha(target), source_kind='first-party clean-room rebuild',
                                boundary_basis='Complete node #115 .text FDE and Rust 1.95.0 STT_FUNC, child builder cycle and ELF RELA placement',
                                source=dict(path=PATH+'/bodies.bin', encoding='binary', offset=offset,
                                            body_sha256=sha(placed)), evidence=PATH+'/README.md', relocations=None))
    # The two builders also share a different emission of the vector drop.
    # Reuse its Rust input and bindings, never duplicate the registered bytes.
    twin = entries[0x5956600]
    mapped = decoded(0x58eeb20)
    check(mapped[0x58eeb3d] == ('cmp', 'rax, 2')
          and mapped[0x58eeb50] == ('call', '0x58ecac0')
          and mapped[0x58ef129] == ('movups', 'xmmword ptr [rbx + 0x30], xmm0')
          and mapped[0x58ef132] == ('mov', 'qword ptr [rbx + 0x40], rax')
          and mapped[0x58ef228] == builder[0x58eb97f] == ('call', '0x5956600'), 'builder cleanup')
    source = 0x5b24900
    _, raw, rows, cie, frame, table = objects[source]
    links = [binding(r, role) for r, role in zip(rows, SPECS[source][2].split(), strict=True)]
    twin_body = place(source, raw, rows, links, twin=True)
    head, record = linked_frame(cie, frame, twin, personality)
    check(twin_body == body(twin['start']) and twin_body != body(source)
          and head == read('.eh_frame', twin['cie'], len(head))
          and record == read('.eh_frame', twin['fde'], len(record))
          and table == read('.gcc_except_table', twin['lsda'], len(table)), 'builder drop twin')
    print('shared vector drop twin', hex(twin['start']), sha(twin_body), 'no credit')
    twin_result = dict(source=source, entry=twin, placed_sha256=sha(twin_body), fde=record.hex())
    doc = dict(target=dict(path=NODE, sha256=SHA), windows=windows, results=results, vector_twin=twin_result)
    files = {'windows.json': (json.dumps(doc, indent=2)+'\n').encode(), 'bodies.bin': out,
             'unplaced.bin': raw_all}
    for name, contents in files.items():
        p = HERE/name
        if args.write:
            p.write_bytes(contents)
        check(p.read_bytes() == contents, name)
    if args.write:
        sys.path.insert(0, str(HERE.parent/'RE-006-node115-orderbook-fde-rebuild'))
        import register
        register.PACKET, register.PREFIX = PATH, PREFIX
        register.PINNED = (*files, 'README.md', 'verify.py', 'state.rs', 'Cargo.toml', 'Cargo.lock')
        register.main()
    else:
        known = {w['id']: w for w in byte_progress.load_registry(ROOT)['windows']}
        check(all(known[w['id']] == w for w in windows), 'registered rows')


if __name__ == '__main__':
    main()
