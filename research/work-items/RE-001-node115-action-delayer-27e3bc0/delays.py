"""RE-001 #3906. ActionDelayer sequence visitors in #115."""
import argparse
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-001-node115-no-voter-2814490'))
from empty import bindings, c, edge, fde_extents, frame_check, lea, sha
from levels import ARRAY, BYTE, JSON, RESUME, SLOTS, imports, unwind




PAIR = 'fam_a_decode::Time, alloc::vec::Vec<fam_a_decode::misc::DelayedAction>'
GROW, FREE, PANIC, ELEM = 0x64e64f8, 0x64df4a0, 0x64df4c0, 0x22f9b80
SLOTS[GROW] = 0x43bbc60
CASES = [
    (0x27e3bc0, 765, 0x18f38a0, 0x18f3d98, 0x264d290, BYTE),
    (0x27e81f0, 731, 0x18f38a0, 0x18f3a83, 0x1c09020, ARRAY),
    (0x2806dd0, 603, 0x2d89740, 0x2d89831, 0x1de2800, JSON),
]


def run(args):
    t = c.Target()
    print('node115', c.SHA)
    imports(t)
    for src, pos, dst in [
        (0x1bdd100, 0x1bdd2e2, 0x18f38a0), (0x1bdd100, 0x1bdd485, 0x18f38a0),
        (0x1f42c60, 0x1f434b9, 0x2d89740), (0x1f42c60, 0x1f435fd, 0x2d89740),
        (0x1de2800, 0x1de292c, 0x1e3e040), (0x1de2800, 0x1de29fd, 0x1e3d700),
        (0x1e3e040, 0x1e3e113, 0x26f99a0), (0x1e3d700, 0x1e3d7c2, 0x2675fd0),
        (0x2675fd0, 0x2676091, 0x1f5ab90), (0x22f9b80, 0x22f9bb0, 0x2309b80),
    ]:
        edge(t, src, pos, dst)
        print('edge', hex(src), hex(pos), hex(dst))
    for site, addr, label in [
        (0x1f43c0b, 0x64204d8, b'struct ActionDelayer with 6 elements'),
        (0x1bde0c9, 0x641d3b0, b'struct ActionDelayer with 6 elements'),
        (0x1f5b90b, 0x64204e8, b'struct DelayedAction with 6 elements'),
        (0x1f42f99, 0x5d305c, b'delayed_actions'), (0x1bddd75, 0x5c99d2, b'delayed_actions'),
    ]:
        if not (lea(t, site) == addr):
            raise AssertionError()
        if not (t.read(t.rel.get(addr, addr), len(label)) == label):
            raise AssertionError()
        print('label', hex(site), hex(addr), label)
    if not (lea(t, 0x26f9a6c) == 0x6405818):
        raise AssertionError()
    if not (t.read(t.rel[0x6405818], struct.unpack('<Q', t.read(0x6405820, 8))[0]).endswith(b'chrono/src/naive/time/mod.rs')):
        raise AssertionError()
    for addr in (0x2676030, 0x22f9bc3, 0x22f9c23):
        if not (t.read(addr+3, 4) == struct.pack('<I', 328)):
            raise AssertionError()
        print('element stride', hex(addr), 328)
    if not (t.read(0x642e2b8+8, 16) == struct.pack('<QII', 64, 1096, 17)):
        raise AssertionError()
    if not (t.read(t.rel[0x642e2b8], 64).endswith(b'serde_core/src/de/value.rs')):
        raise AssertionError()
    if not (t.read(0x5f7454, 13) == b'duplicate key'):
        raise AssertionError()
    frames = {f['start']: f for f in fde_extents.eh_frame_records(t.raw)[1]}
    objects = [c.Obj(p) for p in c.objects(args.deps, 'map_rows')]

    objects.extend(c.Obj(p) for p in args.deps.glob('map_rows_bin-*.fam_a_decode-*.rcgu.o.rcgu.o'))

    def data_section(owner, sym):
        if sym['st_shndx'] == 'SHN_UNDEF':
            [(owner, sym)] = [(o, item) for o in objects for item in (o.st.get_symbol_by_name(sym.name) or [])
                              if isinstance(item['st_shndx'], int)]
        if not (sym['st_value'] == 0):
            raise AssertionError()
        return owner, sym['st_shndx']

    def resolve(owner, sym):
        # Resolve section-local copies first, and undefined references by exact
        # symbol including ThinLTO suffix. A short demangled name is ambiguous.
        section = sym['st_shndx']
        if section == 'SHN_UNDEF':
            [result] = [(o, f) for o in objects for f in o.funcs if f[0] == sym.name]
        else:
            [result] = [(owner, f) for f in owner.funcs
                        if (f[3], f[4]) == (section, sym['st_value'])]
        return result

    def compare(a, n, contains, selected=None):
        if not (frames[a]['end'] == t.fde[a] == a + n):
            raise AssertionError()
        if selected is None:
            [selected] = [(o, f) for o in objects for f in o.funcs
                          if len(f[1]) == n and contains in f[0] and 'MapVisitor' in f[0]]
        obj, fn = selected
        if not (len(fn[1]) == n and contains in fn[0]):
            raise AssertionError()
        name = c.demangle([fn[0]])[0]
        target = t.read(a, n)
        counts, bad, literals = c.operand_check(t, obj, fn, a)
        if not (not bad):
            raise AssertionError()
        rel = c.rows_for(fn)
        result = c.byte_progress.compare(fn[1], target, rel)
        if not (result['relocation_qualified']):
            raise AssertionError()
        frame = frames[a]
        eh = unwind(t, obj, fn, frame) if frame['lsda'] else frame_check(t, frame, obj, fn)
        print(hex(a), hex(a+n), name)
        print('source', sha(fn[1]), 'target', sha(target))
        print('raw', result['raw_equal_bytes'], 'non-reloc', result['equal_non_relocation_bytes'])
        fields = []
        for r in rel:
            off = r['offset']
            delta = struct.unpack_from('<i', target, off)[0]
            fields.append(f"{off}:{r['type']}:{r['addend']}:{delta}")
        print('offset:type:addend:linked_i32', *fields)
        print('CFI', eh['cfi_hex'], 'LSDA', eh.get('lsda_hex', 'absent'))
        return obj, fn, name, target, rel, result, eh, counts, literals


    rows, bodies, seen = [], bytearray(), {}
    for a, n, caller, site, seed, access in CASES:
        edge(t, caller, site, a)
        obj, fn, name, target, rel, result, eh, counts, literals = compare(a, n, 'visit_seq')
        if not (PAIR in name and access in name and b'duplicate key' in literals):
            raise AssertionError()
        if access == JSON:
            want = [seed, GROW, ELEM, FREE, 0x2d9e630, 0x5f7454, 0x2e322d0]
        else:
            want = [0x64df480] + ([0x64df498] if access == BYTE else [])
            want += [seed, GROW, 0x2d9e630, ELEM, FREE, 0x5f7454, 0x18bdb30]
            want += [0x642e2b8, 0x64df520] if access == BYTE else [0x64df498]
        want += [0x2774f80, PANIC, ELEM, FREE, RESUME, PANIC, 0x2777430, RESUME, PANIC]
        bound = bindings(t, obj, fn, a, target, want)
        helpers = {}
        for dst, (_, kind, sym, _), r in zip(want, fn[2], bound, strict=True):
            if dst == 0x642e2b8:
                owner, sec = data_section(obj, sym)
                raw = owner.bytes(sec)
                ptr, length, line, col = struct.unpack('<QQII', raw)
                if not ((ptr, line, col) == (0, 1096, 17)):
                    raise AssertionError()
                [(at, (kind, path, add))] = owner.relocs[sec].items()
                if not ((at, kind, add) == (0, 1, 0)):
                    raise AssertionError()
                src = owner.bytes(path['st_shndx'])[path['st_value']:][:length]
                if not (src.endswith(b'serde_core-1.0.229/src/de/value.rs')):
                    raise AssertionError(src)
                print('count overflow serde_core/src/de/value.rs', line, col, 'different build paths')
                continue
            if dst not in (GROW, seed, 0x2774f80, 0x2777430, 0x2d9e630, ELEM):
                continue
            if dst in helpers:
                continue
            if not (seen.setdefault(dst, r['symbol']) == r['symbol']):
                raise AssertionError()
            child, f = resolve(obj, sym)
            dest = SLOTS.get(dst, dst)
            body = t.read(dest, t.fde[dest]-dest)
            info = dict(compiled=len(f[1]), target=len(body), compiled_sha256=sha(f[1]), target_sha256=sha(body))
            if len(f[1]) == len(body):
                diff = c.byte_progress.compare(f[1], body, c.rows_for(f))
                info.update(qualified=diff['relocation_qualified'], raw=diff['raw_equal_bytes'])
            if dst in (seed, GROW, 0x2777430):
                if not (info['qualified']):
                    raise AssertionError()
            helpers[dst] = info
            print('helper', hex(dest), len(f[1]), len(body), info.get('qualified'), info.get('raw'))
        for shifted in (a-1, a+1):
            if not (not c.byte_progress.compare(fn[1], t.read(shifted, n), rel)['relocation_qualified']):
                raise AssertionError()
        probes = [0, 0x29, n-5]
        pos = next(r['offset'] for r in bound if r['destination'] == hex(seed))
        wrong = 0x264d290 if seed != 0x264d290 else 0x1c09020
        swapped = bytearray(target)
        struct.pack_into('<i', swapped, pos, wrong-a-pos-4)
        if not (c.byte_progress.compare(fn[1], swapped, rel)['relocation_qualified']):
            raise AssertionError()
        try:
            bindings(t, obj, fn, a, swapped, want)
        except AssertionError:
            print('rejected seed', hex(wrong), 'at', hex(a+pos))
        else:
            raise AssertionError('accepted other reader')
        for off in probes:
            corrupt = bytearray(target)
            corrupt[off] ^= 1
            if not (not c.byte_progress.compare(fn[1], corrupt, rel)['relocation_qualified']):
                raise AssertionError()
        for r in rel:
            corrupt = bytearray(target)
            corrupt[r['offset']] ^= 1
            if not (c.byte_progress.compare(fn[1], corrupt, rel)['relocation_qualified']):
                raise AssertionError()
            try:
                bindings(t, obj, fn, a, corrupt, want)
            except AssertionError:
                continue
            raise AssertionError('redirected field accepted')
        print('rejected', len(probes), 'byte changes and', len(rel), 'redirections')
        rows.append(dict(start=a, end=t.fde[a], caller=hex(caller), call_site=hex(site),
                         component='foundation', dependency=None, rust_symbol=name,
                         symbol='ActionDelayer delayed_actions SmallMap::visit_seq ' + access,
                         body_sha256=sha(fn[1]), target_body_sha256=sha(target), offset=len(bodies),
                         raw_equal_bytes=result['raw_equal_bytes'], comparison=result,
                         helpers=helpers, operands=dict(counts), relocations=bound, unwind=eh))
        bodies.extend(fn[1])
    doc = dict(target_sha256=c.SHA, crate='map_rows', windows_total=len(rows), bytes_total=len(bodies),
               raw_equal_bytes=sum(r['raw_equal_bytes'] for r in rows), unique_bodies=len({w["body_sha256"] for w in rows}), windows=rows)
    for file, data in [('bodies.bin', bodies), ('census.json', (json.dumps(doc, indent=2)+'\n').encode())]:
        if args.write:
            (HERE / file).write_bytes(data)
        else:
            if not ((HERE / file).read_bytes() == data):
                raise AssertionError()
if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('deps', type=Path)
    parser.add_argument('--write', action='store_true')
    run(parser.parse_args())
