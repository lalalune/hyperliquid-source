"""Bind the upper Wave 3 Book FDEs to the Entry and Levels serializers on #115."""
import argparse
import io
import itertools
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
PROBE = HERE.parent / 'RE-006-node115-orderbook-fde-wave3'
sys.path.insert(0, str(HERE.parent / 'RE-006-i3915-twap-link'))
from verify import (Target, SHA, byte_windows_io, SHARD, check, prior, sha, word,
                    equal, reject, flip, unwind)
sys.path.insert(0, str(HERE.parent / 'RE-006-i3915-entry-levels-link'))
from link import calls

# Each enclosing sequence calls a borrowed serializer three times and an owned one once.
PARENTS = {0x52f2950: (0x5914e80, 0x5914390), 0x52f6b40: (0x5913e10, 0x5914a90)}
BOOKS = [a for pair in PARENTS.values() for a in pair]
USERS = (0x59d88a0, 0x59d9190), (0x59d84f0, 0x59d9420)
PRICE = 0x59d8f50, 0x59d8160
SIZE = 0x59d95c0, 0x59d8dc0
SLABS = (0x591d180, 0x591d840), (0x591d300, 0x591d5a0)
WAVE2 = HERE.parent / 'RE-006-node115-orderbook-fde-wave2'
STARTS = BOOKS + [*USERS[0], *USERS[1], *PRICE, *SIZE, *SLABS[0], *SLABS[1]]
KEYS = (b'halfs', b'oid_to_key', b'cloid_tracker', b'bod', b'asset', b'user_states',
        b'last_trade_px')


def extract(folder, expected):
    out = {}
    for path in sorted((folder / 'release/deps').glob(
            'orderbook_rmp_wave3-*.orderbook_rmp_wave3.*.rcgu.o')):
        data = path.read_bytes()
        if not data.startswith(b'\x7fELF'):
            continue
        obj = ELFFile(io.BytesIO(data))
        st = obj.get_section_by_name('.symtab')
        for sym in st.iter_symbols():
            if sym['st_info']['type'] != 'STT_FUNC' or not (
                    '..slab..SlabWire' in sym.name or '..Book$u20$' in sym.name or '15serialize_field' in sym.name):
                continue
            idx = sym['st_shndx']
            sec = obj.get_section(idx)
            raw = sec.data()
            if raw not in expected:
                continue
            check(sym['st_value'] == 0 and sec.name == '.text.'+sym.name and
                  len(raw) == sym['st_size'] and raw not in out, 'STT_FUNC bounds')
            rels = obj.get_section_by_name('.rela'+sec.name)
            equal(rels['sh_info'], idx)
            rows = []
            for r in rels.iter_relocations():
                name = st.get_symbol(r['r_info_sym'])
                k = r['r_info_type']
                if k == 2:
                    s = obj.get_section(name['st_shndx'])
                    check(s.name.startswith('.rodata') and name['st_value'] == 0, 'literal')
                    dest, = [key for key in (*KEYS, b'SideMap', b'BookOrders', b'total_sz', b'e', b'l', b'n')
                             if s.data() == key or (key == b'total_sz' and s.data().startswith(key))]
                else:
                    equal(k, 4)
                    dest = name.name or obj.get_section(name['st_shndx']).name.removeprefix('.text.')
                rows.append((r['r_offset'], k, r['r_addend'], dest))
            frames = obj.get_section_by_name('.eh_frame').data()
            pc, = [x['r_offset'] for x in obj.get_section_by_name('.rela.eh_frame').iter_relocations()
                   if st.get_symbol(x['r_info_sym'])['st_shndx'] == idx and
                   (x['r_info_type'], x['r_addend']) == (2, 0)]
            f = pc-8
            c = pc-4-word(frames, pc-4)
            check(0 <= c < f and word(frames, pc) == 0 and word(frames, pc+4) == len(raw),
                  'object FDE')
            out[raw] = (sym.name, rows, frames[c:c+4+word(frames, c)],
                        frames[f:f+4+word(frames, f)])
    equal(set(out), expected)
    return out


def build(expected):
    with tempfile.TemporaryDirectory(dir=ROOT / 'work') as tmp:
        subprocess.run(['cargo', '+1.95.0', 'build', '-j4', '--release', '--locked', '--offline',
                        '--manifest-path', str(PROBE / 'harness/Cargo.toml'), '--target-dir', tmp],
                       check=True, env=dict(os.environ, RUSTFLAGS='-C save-temps'))
        return extract(Path(tmp), expected)


def literals(t):
    base, data = t.sections['.rodata']
    links = {}
    for prefix, keys, suffix in [(b'struct Books', KEYS, b'vobs'),
                                 (b'LongTermStaking', [b'e', b'l', b'n'], b'tuple struct Book'),
                                 (b'false[,:]', [b'SideMap'], b'address'),
                                 (b'max_pxema', [b'BookOrders'], b'BookOrderKey'),
                                 (b'', [b'total_sz'], b'PerpCoin')]:
        context = prefix+b''.join(keys)+suffix
        equal(data.count(context), 1)
        pos = base+data.index(context)+len(prefix)
        for key in keys:
            equal(t.read('.rodata', pos, len(key)), key)
            links[key] = pos
            pos += len(key)
    return links


def witnesses(t):
    rmp = {'write_map_len': (0x57ce100,), 'write_array_len': (0x57ceba0,),
           'write_uint': (0x57d00b0, 0x57cfd20), 'write_str': (0x57cf860, 0x57cf5d0),
           'do_reserve_and_handle': (0x5963a10, 0x5963a10)}
    endpoints = {0x591dd40, 0x591df70, 0x5915100, 0x59154f0, 0x5915330, 0x5915b40}
    wanted = endpoints | {a for pair in rmp.values() for a in pair}
    for shard in [SHARD, SHARD.parent / 'dep-rust-alloc-01.json',
                  *(SHARD.parent / f'dep-vendored-crates-0{i}.json' for i in (1, 5, 6))]:
        for row in json.loads(shard.read_text())['windows']:
            a = row['start']
            if a not in wanted:
                continue
            src = row['source']
            path = src['path']
            if a in endpoints:
                check('RE-006-i3915-entry-levels-link/' in path, 'Entry or Levels')
            elif a == 0x5963a10:
                check('sort-reverse-link/' in path, 'reserve')
            else:
                role, = [name for name, pair in rmp.items() if a in pair]
                check('rmp-encode-link/' in path and role in row['label'], 'RMP witness')
            i = src['offset']
            b = (ROOT / path).read_bytes()[i:i+row['end']-a]
            equal(sha(b), src['body_sha256'])
            equal(b, t.code(a))
            wanted.remove(a)
    equal(wanted, set())
    return rmp


def discover(t):
    # Filter other functions by complete FDE lengths and call graph, then try both
    # assignments for each ambiguous subject. No subject operands supply link values.
    pools = {key: [] for key in ('SideMap', 'BookOrders', 'oid', 'CloidTracker', 'users', 'collect_seq')}
    def add(role, a, *path):
        pools[role].append(a)
        print(role, ' -> '.join(f'{x:#x}/{len(t.code(x))}' for x in (a, *path)),
              sha(t.code(a)))

    for a, f in sorted(t.frames.items()):
        n = f['end']-a
        if n not in (98, 222, 350, 382, 498, 777, 831, 844, 1040, 1165, 1807):
            continue
        c = list(calls(t, a).values())
        if n in (382, 498) and len(c) >= 3 and c[1] == c[2] and c[1] in (
                0x5915100, 0x59154f0, 0x5915330, 0x5915b40):
            add('SideMap', a, c[1])
        if n == 98 and len(c) == 1 and c[0] in (*SLABS[0], *SLABS[1]):
            equal(calls(t, a)[0x33], c[0])
            add('BookOrders', a, c[0])
        if n in (844, 1040):
            entry = calls(t, a).get(0xc3 if n == 844 else 0x1eb)
            if entry in (0x591dd40, 0x591df70):
                add('collect_seq', a, entry)
        if n in (777, 1165) and 0x5314220 in c:
            add('oid', a, 0x5314220)
        if n in (222, 350):
            for child in c:
                if child in t.frames and len(t.code(child)) in (809, 1402) and (
                        0x5319f70 in calls(t, child).values()):
                    add('CloidTracker', a, child, 0x5319f70)
        if n in (831, 1807) and 0x5135280 in c:
            child, = {x for x in c if x in t.frames and len(t.code(x)) == 682}
            add('users', a, child)
    lengths = {'SideMap': (498, 382), 'BookOrders': (98, 98), 'oid': (1165, 777),
               'CloidTracker': (222, 350), 'users': (1807, 831), 'collect_seq': (1040, 844)}
    result = []
    for owned in (False, True):
        group = {}
        for role, choices in pools.items():
            group[role] = [a for a in choices if len(t.code(a)) == lengths[role][owned]
                           and (role != 'BookOrders' or
                                len(t.code(next(iter(calls(t, a).values())))) == (383, 672)[owned])]
            equal(len(group[role]), 1 if role in ('oid', 'CloidTracker') else 2)
        result.append(group)
    return result


def place(a, raw, rows, literals, rmp, fields, owned, choice):
    out = bytearray(raw)
    proofs = []
    key = None
    for i, k, add, sym in rows:
        check(add == -4 and out[i:i+4] == bytes(4), 'RELA')
        if k == 2:
            check(raw[i-2] == 0x8d and raw[i-1] & 0xc7 == 5, 'RIP LEA')
            key = sym.decode()
            role, dest = key, literals[sym]
        else:
            check(k == 4 and raw[i-1] in (0xe8, 0xe9), 'direct branch')
            if sym in fields:
                role = fields[sym]
                dest = choice[role]
            elif 'serialize_newtype_struct' in sym:
                check(key in ('SideMap', 'BookOrders'), 'newtype name')
                role, dest = key, choice[key]
            elif 'collect_seq' in sym:
                role, dest = 'collect_seq', choice['collect_seq']
            elif 'collect_map' in sym:
                role = 'oid' if a in BOOKS else 'users'
                dest = choice[role]
            elif 'CloidTracker' in sym:
                role, dest = 'CloidTracker', choice['CloidTracker']
            else:
                role, = [name for name in rmp if name in sym]
                dest = rmp[role][owned]
        struct.pack_into('<i', out, i, dest+add-(a+i))
        proofs.append(f'{i:x}/{k}/{role}/{dest:x}')
    return bytes(out), proofs


def verify(t, records, funcs):
    pool = literals(t)
    rmp = witnesses(t)
    groups = discover(t)
    for p, (borrowed, owned) in PARENTS.items():
        x = calls(t, p)
        equal([x[i] for i in (0xef, 0x129, 0x22d, 0x25b)], [borrowed]*3+[owned])
        print(f'{p:#x}..{p+len(t.code(p)):#x} ef/129/22d -> {borrowed:#x} 25b -> {owned:#x}')

    blob = bytearray()
    offsets = {}
    cies = set()
    fields = raw_equal = frames = controls = rejected = 0
    wrappers = {}
    sequences = {}
    for owned, group in enumerate(groups):
        users = USERS[owned]
        price, size = PRICE[owned], SIZE[owned]
        field_symbols = {funcs[records[a][1]][0]: role for a, role in
                         [(users[0], 'user_states'), (price, 'last_trade_px'), (size, 'total_sz')]}
        equal(len(field_symbols), 3)
        used = {k: [] for k in ('SideMap', 'BookOrders', 'user_states', 'users', 'collect_seq')}
        for a in BOOKS[owned::2]+[*users, price, size, *SLABS[owned]]:
            r, raw = records[a]
            sym, rows, cie, fde = funcs[raw]
            equal([(i, k, d, 4) for i, k, d, _ in rows],
                  [(m['offset'], m['kind'], m['addend'], m['width']) for m in r['relocations']])
            if a in BOOKS:
                options = {key: group[key] for key in ('SideMap', 'BookOrders', 'oid', 'CloidTracker')}
                options.update(user_states=users, last_trade_px=[price], total_sz=[size])
                equal([field_symbols[s] for _, _, _, s in rows if s in field_symbols],
                      ['user_states', 'last_trade_px', 'total_sz'])
            elif a in SLABS[owned]:
                options = {'collect_seq': group['collect_seq']}
            else:
                options = {'users': group['users']} if a in users else {}
            print(f'{a:#x}..{a+len(raw):#x} {sym}')
            ref = t.code(a)
            matches = []
            for values in itertools.product(*options.values()):
                trial = dict(zip(options, values, strict=True))
                b, proof = place(a, raw, rows, pool, rmp, field_symbols, owned, trial)
                diffs = [i for i, (x, y) in enumerate(zip(b, ref, strict=True)) if x != y]
                print('  trial', *(f'{k}={v:x}' for k, v in trial.items() if len(options[k]) > 1),
                      'unequal offsets', diffs)
                if diffs:
                    rejected += 1
                else:
                    matches.append((trial, b, proof))
            (chosen, placed, proof), = matches
            if a in BOOKS:
                wrappers[a] = chosen['BookOrders']
            elif a in SLABS[owned]:
                sequences[a] = chosen['collect_seq']
            for k in chosen.keys() & used.keys():
                used[k].append(chosen[k])
            count = sum(x == y for x, y in zip(raw, ref, strict=True))
            print(f'  raw {count}/{len(raw)} {sha(raw)} placed {sha(placed)}')
            print('  RELA', *proof)
            frames += unwind(t, a, cie, fde)
            cies.add((t.frames[a]['cie'], cie))
            for i, *_ in rows:
                reject(equal, flip(placed, i), ref)
            reject(equal, placed[:-1], ref)
            reject(equal, flip(placed, 0), ref)
            args = (pool, rmp, field_symbols, owned, chosen)
            reject(equal, place(a, raw, rows[:-1], *args)[0], ref)
            reject(place, a, raw, [(rows[0][0], rows[0][1], -3, rows[0][3])]+rows[1:], *args)
            controls += 8+len(rows)
            if a in BOOKS:
                bad = dict(chosen, total_sz=price, last_trade_px=size)
                reject(equal, place(a, raw, rows, *args[:-1], bad)[0], ref)
                controls += 1
            fields += len(rows)
            raw_equal += count
            offsets[a] = len(blob)
            blob.extend(placed)
        for k, values in used.items():
            equal(sorted(values), sorted(users if k == 'user_states' else group[k]))
    (addr, cie), = cies
    entries = set()
    for p, books in PARENTS.items():
        pair = []
        for owned, book in enumerate(books):
            wrapper = wrappers[book]
            slab = calls(t, wrapper)[0x33]
            seq = sequences[slab]
            entry = calls(t, seq)[(0x1eb, 0xc3)[owned]]
            pair.append(entry)
            print('path', ' -> '.join(hex(x) for x in (p, book, wrapper, slab, seq, entry)))
        equal(*pair)
        entries.add(pair[0])
    equal(entries, {0x591dd40, 0x591df70})
    equal(rejected, 36)
    print(f'shared CIE {addr:#x} {cie.hex()}')
    print(f'{len(offsets)} FDEs, raw {raw_equal}/{len(blob)}, {fields} RELAs, '
          f'placed {len(blob)}/{len(blob)}, frames {frames}+{len(cie)}, '
          f'{rejected} wrong trials, {controls} controls rejected, SHA256 {sha(blob)}')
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
                                  'linked witnesses, literals and tested helper assignments')
        check(row == new or (register and row == old), 'unrelated row change')
        changes[old['id']] = new
    check(len(changes) == len(STARTS), 'registry count')
    if register:
        (HERE / 'placed.bin').write_bytes(blob)
        pins = json.loads((ROOT / byte_windows_io.REGISTRY).read_text())['evidence_sha256']
        for name in ('placed.bin', 'book.py', 'README.md', 'offline.log'):
            pins[f'{rel}/{name}'] = sha((HERE / name).read_bytes())
        byte_windows_io.replace_windows(ROOT, changes, pins)
    equal((HERE / 'placed.bin').read_bytes(), blob)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--register', action='store_true')
    parser.add_argument('--objects', nargs=2, type=Path)
    args = parser.parse_args()
    t = Target()
    print('RE-006 #3915 Book', SHA, sys.version.split()[0], elftools.__version__, capstone.__version__)
    print(subprocess.check_output(['rustc', '+1.95.0', '-vV'], text=True).strip())
    records = {a: prior(t, WAVE2 if a in (*SLABS[0], *SLABS[1]) else PROBE, a) for a in STARTS}
    expected = {b for _, b in records.values()}
    equal(len(expected), 10)
    if args.objects:
        first, second = args.objects
        check(first.resolve() != second.resolve(), 'distinct builds')
        funcs = extract(first, expected)
        equal(funcs, extract(second, expected))
    else:
        funcs = build(expected)
        equal(funcs, build(expected))
    blob, offsets = verify(t, records, funcs)
    sys.stdout.flush()
    registry(t, records, blob, offsets, args.register)


if __name__ == '__main__':
    main()
