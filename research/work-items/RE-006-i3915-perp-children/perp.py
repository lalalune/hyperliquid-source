"""RE-006 #3915. Perpetual lookup. Adapted from MIT RE-006-i3915-children."""
import argparse
import io
import json
from pathlib import Path
import struct
import subprocess
import sys

import capstone
import elftools
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PATH = HERE.relative_to(ROOT).as_posix()
SPOT = HERE.parent/'RE-006-i3915-children'
sys.path.insert(0, str(SPOT))
import verify as shared
from verify import (NODE, SHA, SLOTS, build, byte_progress, check, fde_extents, linked_frame,
                    place, sha, stable, u32)

PREFIX = 'node115-perp-child-'
COLLECT, LOOKUP = 0x5b72fa0, 0x59448b0
SPECS = {
    COLLECT: shared.SPECS[shared.COLLECT],
    LOOKUP: ('8call_mut17h', 892, 'memcmp users orders index trigger trailing regular memcpy location bounds'),
    **{a: s for a, s in shared.SPECS.items() if a not in (shared.COLLECT, shared.LOOKUP)},
}
DIRECT = dict(shared.DIRECT, callback=('8call_mut17h', LOOKUP), regular=('7regular17h', 0x58eb9d0),
              trigger=('7trigger17h', 0x58ed0f0), trailing=('8trailing17h', 0x58ec4f0))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--register', action='store_true')
    args = parser.parse_args()
    check(sha((SPOT/'verify.py').read_bytes()) ==
          'b09651b86e928a4aa8d950880421c3914a7ecc29dbc8b15c04a71477ac66648c', 'shared verifier')
    # Configure the spot packet's locked builds and object extraction for this crate.
    shared.HERE, shared.COLLECT, shared.LOOKUP, shared.SPECS = HERE, COLLECT, LOOKUP, SPECS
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

    for caller, site in ((0x58eb9d0, 0x58ebc6c), (0x58ed0f0, 0x58ed440)):
        check(decoded(caller)[site] == ('call', hex(COLLECT)), 'recursive edge')
        print('builder', hex(caller), hex(site), sha(body(caller)))
    callback = decoded(LOOKUP)
    check(callback[0x5944b94] == ('cmp', 'dword ptr [rdx], 2')
          and callback[0x5944b97] == ('jne', '0x5944bb1')
          and callback[0x5944b99] == ('add', 'rdx, 8')
          and callback[0x5944bb1] == ('mov', 'rsi, qword ptr [rsi + 0x110]')
          and callback[0x5944b54] == ('cmp', 'dword ptr [rdx + rax], 2')
          and callback[0x5944bcd] == callback[0x5944bf3] == ('mov', 'edx, 0xa8')
          and decoded(0x58eb9d0)[0x58ebdde] == ('movlps', 'qword ptr [r15 + 0xa8], xmm0'), 'dispatch')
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
        if a == COLLECT:
            check(raw == (SPOT/'unplaced.bin').read_bytes()[:n], 'collector twin')
            for index in (0, 3):
                wrong = list(bindings)
                wrong[index] = ('callback', 4, 0x5944560)
                check(place(a, raw, rows, wrong) != target, 'spot callback')
            print('same unplaced collector as spot, two wrong callback controls, no credit')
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
        if a == LOOKUP:
            windows.append(dict(id=PREFIX+f'{a:x}', target='node115', component='orderbook',
                                label=f'Perpetual child lookup and three-way order rendering ({a:#x})',
                                start=a, end=a+n, target_body_sha256=sha(target),
                                source_kind='first-party clean-room rebuild',
                                boundary_basis='Complete node #115 .text FDE and Rust 1.95.0 STT_FUNC, recursive builder edges and ELF RELA placement',
                                source=dict(path=PATH+'/bodies.bin', encoding='binary', offset=offset,
                                            body_sha256=sha(placed)), evidence=PATH+'/README.md', relocations=None))
    doc = dict(target=dict(path=NODE, sha256=SHA), windows=windows, results=results,
               collector_twin_of=0x5b83370, wrong_callback_controls=2)
    files = {'windows.json': (json.dumps(doc, indent=2, sort_keys=True)+'\n').encode(), 'bodies.bin': out,
             'unplaced.bin': raw_all}
    for name, contents in files.items():
        p = HERE/name
        if args.write:
            p.write_bytes(contents)
        check(p.read_bytes() == contents, name)
    if args.register:
        sys.path.insert(0, str(HERE.parent/'RE-006-node115-orderbook-fde-rebuild'))
        import register
        register.PACKET, register.PREFIX = PATH, PREFIX
        register.PINNED = (*files, 'README.md', 'perp.py', 'state.rs', 'Cargo.toml', 'Cargo.lock')
        register.main()
    elif not args.write:
        known = {w['id']: w for w in byte_progress.load_registry(ROOT)['windows']}
        check(all(known[w['id']] == w for w in windows), 'registered rows')


if __name__ == '__main__':
    main()
