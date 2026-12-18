"""Link #115 slab Entry and Levels writers from the two-build serde probe."""
import argparse
import io
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

import capstone
import elftools
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = Path.cwd()
PROBE = HERE.parent / 'RE-006-node115-orderbook-serde-types'
sys.path.insert(0, str(HERE.parent / 'RE-006-i3915-twap-link'))
from verify import (Target, SHA, byte_windows_io, SHARD, check, prior, sha, word,
                    equal, reject, flip, unwind)

# Each pair has the same unplaced bytes. Distinguish callers by FDE and direct call.
PAIRS = {
    887: [(0x591d9c0, 0x507d9d0, 0x1af), (0x591e1a0, 0x5075860, 0x1af)],
    552: [(0x591dd40, 0x5272f00, 0xc3), (0x591df70, 0x528afd0, 0xc3)],
    518: [(0x5915720, 0x5090450, 0x11b), (0x5915930, 0x507e2a0, 0x11b)],
    557: [(0x5915100, 0x52fc790, 0xc0), (0x59154f0, 0x52fda50, 0xc0)],
    443: [(0x5915330, 0x52fcd20, 0xcd), (0x5915b40, 0x52f4ac0, 0xcd)],
}
STARTS = [a for pair in PAIRS.values() for a, _, _ in pair]


def literal(obj, st, sym):
    sec = obj.get_section(sym['st_shndx'])
    check(sym['st_value'] == 0, 'literal base')
    if sec.name.startswith('.rodata'):
        return sec.data()
    check(sec.name.startswith('.data.rel.ro.') and len(sec.data()) == 24, 'Location')
    ptr, length, line, col = struct.unpack('<QQII', sec.data())
    rel, = obj.get_section_by_name('.rela'+sec.name).iter_relocations()
    check((ptr, rel['r_offset'], rel['r_info_type']) == (0, 0, 1), 'path RELA')
    name = st.get_symbol(rel['r_info_sym'])
    pos = name['st_value']+rel['r_addend']
    data = obj.get_section(name['st_shndx']).data()[pos:pos+length]
    check(len(data) == length and data.endswith(b'/serde_json-1.0.154/src/ser.rs'),
          'compiled Location path')
    return line, col


def extract(folder):
    out = {}
    for path in sorted((folder / 'release/deps').glob(
            'orderbook_serde_types-*.orderbook_serde_types.*.rcgu.o')):
        data = path.read_bytes()
        if not data.startswith(b'\x7fELF'):
            continue
        obj = ELFFile(io.BytesIO(data))
        st = obj.get_section_by_name('.symtab')
        for sym in st.iter_symbols():
            n = sym['st_size']
            if sym['st_info']['type'] != 'STT_FUNC' or n not in PAIRS:
                continue
            role = '..slab..Entry' if n in (887, 552) else '..levels..Levels'
            if role not in sym.name or '9serialize' not in sym.name:
                continue
            idx = sym['st_shndx']
            sec = obj.get_section(idx)
            check(sym['st_value'] == 0 and sec.name == '.text.'+sym.name and
                  sec.data_size == n, 'STT_FUNC bounds')
            rels = obj.get_section_by_name('.rela'+sec.name)
            check(rels['sh_info'] == idx, 'RELA section')
            rows = []
            for r in rels.iter_relocations():
                name = st.get_symbol(r['r_info_sym'])
                k = r['r_info_type']
                dest = literal(obj, st, name) if k == 2 else name.name
                if not dest:
                    dest = obj.get_section(name['st_shndx']).name.removeprefix('.text.')
                rows.append((r['r_offset'], k, r['r_addend'], dest))
            frames = obj.get_section_by_name('.eh_frame').data()
            pc, = [x['r_offset'] for x in obj.get_section_by_name('.rela.eh_frame').iter_relocations()
                   if st.get_symbol(x['r_info_sym'])['st_shndx'] == idx and
                   (x['r_info_type'], x['r_addend']) == (2, 0)]
            f = pc-8
            c = pc-4-word(frames, pc-4)
            check(0 <= c < f and word(frames, pc) == 0 and word(frames, pc+4) == n,
                  'object FDE')
            out.setdefault(n, []).append((sec.data(), rows, frames[c:c+4+word(frames, c)],
                                          frames[f:f+4+word(frames, f)]))
    equal({k: len(v) for k, v in out.items()}, {n: 2 if n in (887, 552) else 1 for n in PAIRS})
    return out


def build():
    with tempfile.TemporaryDirectory(dir=ROOT / 'work') as tmp:
        subprocess.run(['cargo', '+1.95.0', 'build', '-j4', '--release', '--locked', '--offline',
                        '--manifest-path', str(PROBE / 'harness/Cargo.toml'), '--target-dir', tmp],
                       check=True, env=dict(os.environ, RUSTFLAGS='-C save-temps'))
        return extract(Path(tmp))


def calls(t, a):
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    return {pc-a: int(arg, 16) for pc, n, op, arg in cs.disasm_lite(t.code(a), a)
            if n == 5 and op == 'call' and arg.startswith('0x')}


def discover(t):
    # Inspect other FDEs only. Each search has one or two candidates.
    pools = {n: [] for n in PAIRS}
    for a, f in t.frames.items():
        n = f['end']-a
        if n not in (887, 1714, 367, 847, 1831) or a in STARTS:
            continue
        c = calls(t, a)
        if n == 887 and c.get(0x68) == c.get(0xf0) == 0x50708e0 and c.get(0x1fb) == 0x510d230:
            pools[887].append((a, c[0x29d]))
        if n == 1714 and c.get(0xe9) == c.get(0x148) == c.get(0x20c) == c.get(0x276) == 0x57cfd20:
            pools[552].append((a, c[0x3ce]))
        if n == 367 and c.get(15) == 0x510d230 and c.get(0x161) == 0x5963a10:
            if calls(t, c[0x11d]).get(0x155) == 0x5138500:
                pools[518].append((a, c[0x11d]))
        if n == 847 and c.get(0x203) == 0x5138500 and c.get(0x17b) == c.get(0x225):
            pools[557].append((a, c[0x17b]))
        if n == 1831 and c.get(0x228) == 0x5138500 and c.get(0x9f) == 0x57ceba0:
            pools[443].append((a, c[0x283]))
    for n, pairs in pools.items():
        equal(len(pairs), 1 if n == 552 else 2)
        for a, b in pairs:
            print(f'candidate for {n}: {a:#x}..{a+len(t.code(a)):#x} {sha(t.code(a))} child {b:#x}')
    equal({v for _, v in pools[557]}, {v for _, v in pools[443]})
    equal(len({v for _, v in pools[557]}), 2)
    return {n: [a for a, _ in pairs] for n, pairs in pools.items()}


def bindings(t):
    # Established external symbol placements, checked against their linked bodies.
    table = {
        'write_uint': (0x57cfd20, 'rmp-encode'),
        'write_map_len': (0x57ce100, 'rmp-encode'),
        'write_array_len': (0x57ceba0, 'rmp-encode'),
        'write_str': (0x57cf860, 'rmp-encode'),
        'do_reserve_and_handle': (0x5963a10, 'sort-reverse'),
        'format_escaped_str_contents': (0x50a3510, 'json-string-writers'),
        'panic_const_add_overflow': (0x1681da0, 'p256-keccak-sha2'),
        'panic_const_sub_overflow': (0x1681e40, 'p256-keccak-sha2'),
    }
    links = {}
    wanted = {a for a, _ in table.values()}
    shards = ['dep-rust-core-01', 'dep-rust-alloc-01', 'dep-vendored-crates-01',
              'dep-vendored-crates-05']
    for shard in shards:
        rows = json.loads((SHARD.parent / (shard+'.json')).read_text())['windows']
        for r in rows:
            a = r['start']
            if a not in wanted:
                continue
            role, = [k for k, v in table.items() if v[0] == a]
            src = r['source']
            check(table[role][1]+'-link/' in src['path'], 'wrong linked packet')
            j = src['offset']
            b = (ROOT / src['path']).read_bytes()[j:j+r['end']-a]
            equal(sha(b), src['body_sha256'])
            equal(b, t.code(a))
            links[role] = a
    equal(set(links), set(table))
    prior(t, PROBE, 0x58621d0)
    links['serialize_newtype_variant'] = 0x58621d0
    base, ro = t.sections['.rodata']
    for key, context in [(b'o', b'last_trade_pxvobs'), (b'levels', b'reduce_onlyOidlevelsEntry')]:
        equal(ro.count(context), 1)
        links[key] = base+ro.index(context)+14
        equal(t.read('.rodata', links[key], len(key)), key)
    equal(t.read('.text', 0x58621d0+0xfa, 3), bytes.fromhex('488d35'))
    disp, = struct.unpack('<i', t.read('.text', 0x58621d0+0xfd, 4))
    equal(0x58621d0+0x101+disp, links[b'o']-1)
    data = t.elf.get_section_by_name('.data.rel.ro')
    t.sections['.data.rel.ro'] = data['sh_addr'], data.data()
    dyn = t.elf.get_section_by_name('.dynsym')
    locs = {0x64b6cd8: (2022, 9), 0x64b6cc0: (2032, 9)}
    slots = {0x64df508: 'memcpy', 0x64df520: 'panic_const_add_overflow',
             0x64df848: 'panic_const_sub_overflow'}
    seen = set()
    for r in t.elf.get_section_by_name('.rela.dyn').iter_relocations():
        p, k, add = r['r_offset'], r['r_info_type'], r['r_addend']
        if p not in slots and p not in locs:
            continue
        check(p not in seen, 'duplicate relocation')
        seen.add(p)
        if p in slots:
            role = slots[p]
            equal(t.read('.got', p, 8), bytes(8))
            if role == 'memcpy':
                equal((k, add, dyn.get_symbol(r['r_info_sym']).name), (6, 0, role))
            else:
                equal((k, r['r_info_sym'], add), (8, 0, links[role]))
            links[role] = p
        else:
            equal((k, r['r_info_sym']), (8, 0))
            ptr, length, line, col = struct.unpack('<QQII', t.read('.data.rel.ro', p, 24))
            equal((ptr, line, col), (0, *locs[p]))
            path = t.read('.rodata', add, length)
            check(path.endswith(b'/serde_json/src/ser.rs'), 'target path')
            links[line, col] = p
        print(f'dynamic {p:#x} type {k} addend {add:#x}')
    equal(seen, set(locs) | set(slots))
    return links


def place(a, raw, rows, links, callee):
    out = bytearray(raw)
    proof = []
    nested = {887: '..slab..Order', 552: '..slab..Order', 518: 'serialize_entry',
              557: 'collect_map', 443: 'collect_map'}[len(raw)]
    used = 0
    for i, k, add, sym in rows:
        check(add == -4 and out[i:i+4] == bytes(4), 'RELA addend or overlap')
        if k == 2:
            check(raw[i-2] == 0x8d and raw[i-1] & 0xc7 == 5, 'RIP LEA')
            role, dest = str(sym).replace(' ', ''), links[sym]
        else:
            if k == 4:
                check(raw[i-1] in (0xe8, 0xe9), 'direct branch')
            else:
                if sym == 'memcpy':
                    check(k == 9 and raw[i-3:i-1] == b'\x48\x8b' and raw[i-1] & 0xc7 == 5,
                          'memcpy GOT load')
                else:
                    check(k == 9 and raw[i-2:i] == b'\xff\x15', 'GOT call')
            if nested in sym:
                equal(k, 4)
                role, dest = nested, callee
                used += 1
            else:
                role, = [name for name in links if isinstance(name, str) and name in sym]
                dest = links[role]
        struct.pack_into('<i', out, i, dest+add-(a+i))
        proof.append(f'{i:x}/{k}/{role}/{dest:x}')
    equal(used, 1)
    return bytes(out), proof


def verify(t, records, compiled):
    pools = discover(t)
    links = bindings(t)
    blob = bytearray()
    offsets = {}
    cies = set()
    fields = raw_equal = frames = controls = 0
    for n, pair in PAIRS.items():
        chosen = []
        for idx, (a, caller, site) in enumerate(pair):
            equal(calls(t, caller)[site], a)
            print(f'caller {caller:#x}..{caller+len(t.code(caller)):#x} +{site:#x} -> {a:#x}')
            raw, rows, cie, fde = compiled[n][idx % len(compiled[n])]
            r, old = records[a]
            equal(raw, old)
            equal([(i, k, d, 4) for i, k, d, _ in rows],
                  [(o['offset'], o['kind'], o['addend'], o['width']) for o in r['relocations']])
            ref = t.code(a)
            matches = []
            for candidate in pools[n]:
                placed, proof = place(a, raw, rows, links, candidate)
                diffs = [i for i, (x, y) in enumerate(zip(placed, ref, strict=True)) if x != y]
                print(f'  trial {candidate:#x} unequal offsets', diffs)
                if not diffs:
                    matches.append((candidate, placed, proof))
            (dest, placed, proof), = matches
            chosen.append(dest)
            count = sum(x == y for x, y in zip(raw, ref, strict=True))
            print(f'{a:#x}..{a+n:#x} raw {count}/{n} {sha(raw)} placed {sha(placed)}')
            print('  RELA', *proof)
            frames += unwind(t, a, cie, fde)
            cies.add((t.frames[a]['cie'], cie))
            for i, *_ in rows:
                reject(equal, flip(placed, i), ref)
            reject(equal, placed[:-1], ref)
            reject(equal, flip(placed, 0), ref)
            if n == 443:
                reject(place, a, raw, rows[:-1], links, dest)
            else:
                reject(equal, place(a, raw, rows[:-1], links, dest)[0], ref)
            reject(place, a, raw, [(rows[0][0], rows[0][1], -3, rows[0][3])]+rows[1:],
                   links, dest)
            controls += 8+len(rows)
            if n in (518, 887):
                bad = dict(links)
                bad[2022, 9] = links[2032, 9]
                reject(equal, place(a, raw, rows, bad, dest)[0], ref)
                controls += 1
            fields += len(rows)
            raw_equal += count
            offsets[a] = len(blob)
            blob.extend(placed)
        equal(set(chosen), set(pools[n]))
    (addr, cie), = cies
    print(f'shared CIE {addr:#x} {cie.hex()}')
    print(f'{len(offsets)} FDEs, raw {raw_equal}/{len(blob)}, {fields} RELAs, '
          f'placed {len(blob)}/{len(blob)}, frames {frames}+{len(cie)}, '
          f'{controls} controls rejected, SHA256 {sha(blob)}')
    return bytes(blob), offsets


def registry(t, records, blob, offsets, register):
    rel = HERE.relative_to(ROOT).as_posix()
    filename = f'{rel}/placed.bin'
    changes = {}
    for row in json.loads(SHARD.read_text())['windows']:
        a = row['start']
        if a not in offsets:
            continue
        r, raw = records[a]
        old = row.get('prior_candidate', row)
        check(old['id'] == r['id'] and old['source']['body_sha256'] == sha(raw) and
              old['target_body_sha256'] == sha(t.code(a)) and old['end'] == a+len(raw)
              and old['component'] == 'orderbook' and old.get('relocations'), 'prior row')
        source = dict(path=filename, encoding='binary', offset=offsets[a],
                      body_sha256=sha(blob[offsets[a]:offsets[a]+len(raw)]))
        new = dict(old, source=source, prior_candidate=old, relocations=None,
                   evidence=f'{rel}/README.md',
                   boundary_basis='Complete #115 FDE, rustc 1.95.0 ThinLTO, placed from '
                                  'ELF slots, literal pools and tested helper assignments')
        check(row == new or (register and row == old), 'unrelated row change')
        changes[old['id']] = new
    check(len(changes) == len(STARTS), 'registry count')
    if register:
        (HERE / 'placed.bin').write_bytes(blob)
        pins = json.loads((ROOT / byte_windows_io.REGISTRY).read_text())['evidence_sha256']
        for name in ('placed.bin', 'link.py', 'README.md', 'offline.log'):
            pins[f'{rel}/{name}'] = sha((HERE / name).read_bytes())
        byte_windows_io.replace_windows(ROOT, changes, pins)
    equal((HERE / 'placed.bin').read_bytes(), blob)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--register', action='store_true')
    parser.add_argument('--objects', nargs=2, type=Path, help='reuse two separate save-temps target dirs')
    args = parser.parse_args()
    t = Target()
    print('RE-006 #3915 Entry and Levels', SHA, sys.version.split()[0],
          elftools.__version__, capstone.__version__)
    print(subprocess.check_output(['rustc', '+1.95.0', '-vV'], text=True).strip())
    records = {a: prior(t, PROBE, a) for a in STARTS}
    if args.objects:
        first, second = args.objects
        check(first.resolve() != second.resolve(), 'distinct builds')
        funcs = extract(first)
        equal(funcs, extract(second))
    else:
        funcs = build()
        equal(funcs, build())
    blob, offsets = verify(t, records, funcs)
    sys.stdout.flush()
    registry(t, records, blob, offsets, args.register)


if __name__ == '__main__':
    main()
