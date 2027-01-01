"""RE-005. Compare both heartbeat map consumers in one object set, including failed bindings."""
import argparse
from io import BytesIO
from elftools.elf.elffile import ELFFile
import json
from pathlib import Path
import runpy
import shutil
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = Path.cwd()
WI = ROOT/'research/work-items'
SNAPSHOT = WI/'RE-005-node115-serialization-heartbeat-snapshot'
h = runpy.run_path(str(SNAPSHOT/'rebuild.py'))
g = runpy.run_path(str(h['MAPS']/'rebuild.py'))
check, frame, sha = h['check'], h['frame'], h['sha']
SNAP, OPTIONS, STAKES, TWIN = h['SNAP'], h['OPTIONS'], h['STAKES'], 0x2e064e0
GROUP, WEIGHTS, DROP = g['GROUP'], g['WEIGHTS'], g['DROP_W']
DEDUP = 0x2318720
EDGES = h['EDGES'] | {a: g['EDGES'][a] for a in (GROUP, WEIGHTS, DROP)}
EDGES[TWIN] = EDGES[STAKES]
ENTRY = 0x29356c0
EDGES[ENTRY] = [(4, 'decode_u8_array', 0x2cd7d20), (4, '6Decode6decode', 0x2cd7ac0)]


def build(out, units):
    for src, name in [(h['PREV']/'pair.rs', 'pair.rs'), (h['PREV']/'support.rs', 'signatures.rs'),
                      (h['MAPS']/'support.rs', 'support.rs')]:
        shutil.copyfile(src, out/name)
    flags = ['rustc', '+1.95.0', '-Copt-level=3', '-Coverflow-checks=yes', '-Csymbol-mangling-version=v0']

    def library(name, src, *extra, edition=2021):
        subprocess.run(flags+[f'--edition={edition}', '--crate-type=rlib', '--crate-name='+name,
                       '-Cembed-bitcode=yes', *extra, '-o', 'lib'+name+'.rlib', src], cwd=out, check=True)

    library('support', out/'support.rs')
    library('bincode_fork', h['base']['FORK'])
    library('jem_shim', h['tc']['JEM'], '-Ccodegen-units=1', edition=2024)
    code = (SNAPSHOT/'snapshot.rs').read_text()
    start, end = code.index('#[inline]\nfn tag'), code.index('impl Decode for Prefix')
    helpers = code[start:end].replace('fn maybe', 'pub fn maybe')
    (out/'options.rs').write_text('use bincode_fork::*;\n'+helpers)
    library('options', 'options.rs', '--extern', 'bincode_fork=libbincode_fork.rlib')
    code = code[:start]+'use options::maybe;\n'+code[end:]
    # Two distinct sort consumers. The group can inline collection while
    # the outer snapshot uses from_vec out of line.
    collect = code[code.index('    fn from_vec'):code.index('    fn sorted_unique')]
    reader = """    #[inline(never)]
    fn from_reader<R: Reader>(d: &mut DecoderImpl<R, Configuration>) -> Result<Self, DecodeError> {
        Ok(Self::collect_rows(read_vec(d, entry)?))
    }
"""
    code = code.replace('impl Weights {', 'impl Weights {\n'+reader+collect.replace('from_vec', 'collect_rows'))
    code = code.replace('Ok(Self(Decode::decode(d)?, members(d)?))',
                        'Ok(Self(Weights::from_reader(d)?, members(d)?))')
    code = code.replace('black_box(Snapshot::', 'black_box(Weights::from_reader::<SliceReader> as *const ()); black_box(Snapshot::')
    wrappers = (WI/'RE-005-node115-serialization-addr20-u64-decode/harness/pair.rs').read_text()
    code = code.replace('type Key =', wrappers[wrappers.index('pub struct Inner'):wrappers.index('#[repr(C)]')]+'type Key =')
    code = code.replace('Ok((decode_u8_array(d)?, u64::decode(d)?))',
                        'Ok((Addr::decode(d)?.0.0, u64::decode(d)?))')
    (out/'snapshot.rs').write_text(code)
    subprocess.run(flags+['--edition=2021', '--crate-type=bin', '--emit=obj', f'-Ccodegen-units={units}',
                   '-Crelocation-model=pie', '--extern', 'bincode_fork=libbincode_fork.rlib',
                   '--extern', 'support=libsupport.rlib', '--extern', 'jem_shim=libjem_shim.rlib',
                   '--crate-name=node', '--extern', 'options=liboptions.rlib', 'snapshot.rs'],
                   cwd=out, check=True)
    return list(frame['collect_objs'](out)), sha(code.encode())


def collect(t, units):
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as tmp:
        objs, source = build(Path(tmp), units)
    prefix, data = h['cross_crate_prefix'](objs)
    extract = h['extract']
    picks = {
        SNAP: extract(objs, '8Snapshot', '6Decode6decode'),
        GROUP: extract(objs, '5Group', '6Decode6decode', 'NtB6_5Group'),
        OPTIONS: prefix,
        WEIGHTS: extract(objs, '7Weights11from_reader'),
    }
    if units != 5:
        return {hex(a): dict(size=len(b), sha256=sha(b)) for a, (b, _, _, _) in picks.items()}
    picks.update({
        ENTRY: extract(objs, '4node5entry'),
        STAKES: extract(objs, 'drop_in_place', '6option6Option', '5Group'),
        h['PREFIX']: extract(objs, 'drop_in_place', '6Prefix'),
        h['TAIL']: extract(objs, '_RNvMs', '7Weights8from_vec'),
        DEDUP: extract(objs, 'dedup_by', '7Weights8from_vec'),
        DROP: extract(objs, 'drop_in_place', '7Weights'),
    })
    picks[TWIN] = picks[STAKES]
    other = extract(objs, 'dedup_by', '7Weights12collect_rows')
    check(other[0] == picks[DEDUP][0] and not other[2] and
          frame['linked_program'](other[3]) == frame['linked_program'](picks[DEDUP][3]), 'dedup fold')
    h['qc']['slots'](t)
    dyn = t.secs['.rela.dyn']
    slots = {a: d for a, k, d in struct.iter_unpack('<QQq', t.data[dyn['offset']:dyn['offset']+dyn['size']]) if k == 8}
    check(h['base']['calls'](t.body(0x232b210, t.fdes[0x232b210]['range']), 0x232b210)[0x232b276] == SNAP,
          'snapshot caller')
    got = h['GOT'] | g['GOT']
    rows, refs, gaps = [], {}, {}
    for a, (b, name, rels, unwind) in picks.items():
        f = t.fdes[a]
        check(t.table[a] == f['fde'] and len(b) == f['range'], 'FDE '+hex(a))
        z = t.body(a, len(b))
        validate = g['validate'] if a in (GROUP, WEIGHTS, DROP) else h['validate']
        metrics = validate(a, b, z, rels) if a not in (TWIN, ENTRY) else validate(a, b, z, rels, EDGES[a])
        annotated = []
        for r, (kind, _, dst) in zip(rels, EDGES[a], strict=True):
            sym = r['symbol'].removeprefix('.text.')
            current = dict(r, destination=hex(dst))
            if kind == 9:
                check(slots[dst] == got[dst], 'dynamic slot')
                current['resolved'] = hex(slots[dst])
            if a == OPTIONS and kind == 2:
                raw = data[r['offset']]
                sec = t.secs['.rodata']
                pos = dst-sec['address']
                check(0 <= pos <= sec['size']-len(raw), 'literal section')
                pos += sec['offset']
                check(raw == t.data[pos:pos+len(raw)], 'literal')
                current['literal'] = raw.hex()
            elif kind != 9 and dst != 0x63f0a50:
                check(dst in t.fdes, 'external FDE')
                (owner, section, _), = [v for v in objs if v[2] == sym]
                child = owner.section(section)
                if dst in picks:
                    check(sym == (other[1] if dst == DEDUP and a == WEIGHTS else picks[dst][1]), 'edge '+hex(dst))
                else:
                    gaps[hex(dst)] = dict(symbol=sym, source_size=len(child), source_sha256=sha(child),
                                           target_size=t.fdes[dst]['range'], target_sha256=sha(t.body(dst, t.fdes[dst]['range'])))
                refs.setdefault(sym, []).append([hex(a), r['offset'], hex(dst)])
            annotated.append(current)
        rows.append(dict(start=hex(a), size=len(b), symbol=name, fde=hex(f['fde']), source_hex=b.hex(),
                         source_sha256=sha(b), target_sha256=sha(z), relocations=annotated, **metrics, **unwind))
    conflicts = {}
    for sym, sites in refs.items():
        destinations = sorted({d for _, _, d in sites})
        if len(destinations) < 2:
            continue
        # Verify object identity before comparing placement. A matching
        # demangled name alone would not rule out distinct local copies.
        (owner, section, _), = [v for v in objs if v[2] == sym]
        local = '9from_iter' not in sym
        for caller, off, _ in sites:
            name = picks[int(caller, 16)][1]
            (o, idx, _), = [v for v in objs if v[2] == name]
            (ref,) = [k for pos, kind, add, k in o.rel[idx] if (pos, kind, add) == (off, 4, -4)]
            if local:
                check(o is owner and o.syms[ref] == ('', 3, section, 0, 0), 'same section')
            else:
                check(o is not owner and o.syms[ref] == (sym, 0, 0, 0, 0), 'undefined reference')
        trials = {}
        for choice in destinations:
            failed = []
            for caller, off, d in sites:
                a = int(caller, 16)
                value = struct.pack('<i', int(choice, 16)-a-off-4)
                if value != t.body(a, len(picks[a][0]))[off:off+4]:
                    failed.append([caller, off])
            check(failed and len(failed) < len(sites), 'ambiguous placement')
            trials[choice] = failed
        conflicts[sym] = dict(sites=sites, rejected_fields=trials, section=section,
                              binding='same section' if local else 'one external definition')
    check(picks[STAKES][1] in conflicts, 'two cleanup copies')
    # Follow matched tree drops and the deque allocation failure edge.
    expected = {
        0x2cd7d20: [],
        0x2447f90: [0x64df4a0]*4+[0x642fba8, 0x64df830, 0x642fc20, 0x64df830],
        0x246e3a0: [0x2447f90],
        0x2474d20: [0x64df4a0]*4+[0x642fba8, 0x64df830],
        0x24ce380: [0x64df508, 0x64df508, 0x64df568, 0x64df588, 0x64df498, 0x64df4a0, 0x2488570, 0x63f0a50],
        0x26c6ef0: [0x64dfb50],
        0x2488570: [0x64df568, 0x64df508],
    }
    got.update({0x64df830: 0x1680c10, 0x64df498: 0x141e264, 0x64df588: 0x635a7a0})
    imported = {0x64df508: 'memcpy', 0x64df568: 'memmove', 0x64dfb50: 'memcmp'}
    elf = ELFFile(BytesIO(t.data))
    symbols = elf.get_section_by_name('.dynsym')
    names = {r['r_offset']: symbols.get_symbol(r['r_info_sym']).name
             for r in elf.get_section_by_name('.rela.dyn').iter_relocations() if r['r_offset'] in imported}
    check(names == imported, 'dynamic names')
    for a, dests in expected.items():
        name = gaps.pop(hex(a))['symbol']
        (o, idx, _), = [v for v in objs if v[2] == name]
        b = o.section(idx)
        f = t.fdes[a]
        check(t.table[a] == f['fde'] and f['range'] == len(b), 'child extent')
        z = t.body(a, len(b))
        fields = []
        for (off, kind, add, ref), dst in zip(o.rel.get(idx, []), dests, strict=True):
            sym, _, sec, _, _ = o.syms[ref]
            sym = sym or o.section_name(sec)
            check(add == -4 and b[off:off+4] == bytes(4) and
                  a+off+4+struct.unpack_from('<i', z, off)[0] == dst, 'operand')
            r = dict(offset=off, type=kind, addend=add, width=4, symbol=sym, destination=hex(dst))
            if dst in imported:
                check(kind == 9 and sym == imported[dst], 'import')
            elif dst in got:
                check(kind == 9 and slots[dst] == got[dst], 'slot')
                r['resolved'] = hex(slots[dst])
            elif dst in (0x642fba8, 0x642fc20):
                (pos, k, delta, symbol), = o.rel[sec]
                raw = o.section(sec)
                file = o.section(o.syms[symbol][2])[:95]
                check((pos, k, delta, kind, len(raw), slots[dst]) == (0, 1, 0, 2, 24, 0x43a956), 'Location')
                for va, data, label in [(dst, raw, '.data.rel.ro'), (slots[dst], file, '.rodata')]:
                    section = t.secs[label]
                    start = va-section['address']
                    check(0 <= start <= section['size']-len(data), 'data bounds')
                    start += section['offset']
                    check(t.data[start:start+len(data)] == data, 'Location bytes')
                r.update(location=raw.hex(), file=file.decode())
            elif dst == 0x2488570:
                check(kind == 4 and '5Guard' in sym, 'guard')
                gaps[hex(dst)] = dict(symbol=sym)
            elif dst == 0x2447f90:
                check(kind == 4 and sym == next(x['symbol'] for x in rows if x['start'] == hex(dst)), 'next')
            else:
                check(kind == 4 and dst == 0x63f0a50 and sym == '_Unwind_Resume', 'resume')
            fields.append(r)
        metrics = h['compare'](b, z, fields)
        check(metrics['relocation_qualified'], 'child fixed '+hex(a))
        rows.append(dict(start=hex(a), size=len(b), symbol=name, fde=hex(f['fde']), source_hex=b.hex(),
                         source_sha256=sha(b), target_sha256=sha(z), relocations=fields,
                         **metrics, **frame['extract_frame'](o, idx)))
    rec = dict(target=dict(path=h['base']['TARGET'], sha256=h['SHA']), source_sha256=source,
               windows=len(rows), rows=rows, conflicts=conflicts, external_objects=gaps,
               dedup_alias=other[1])
    rec['unwind'] = frame['verify_records'](rec, t)
    return rec


def controls(t, rec):
    count = 0
    for row in rec['rows']:
        a = int(row['start'], 16)
        b = bytes.fromhex(row['source_hex'])
        z = t.body(a, len(b))
        rels = row['relocations']

        def accepts(target):
            return (len(target) == len(b) and h['compare'](b, target, rels)['relocation_qualified'] and
                    all(a+r['offset']+4+struct.unpack_from('<i', target, r['offset'])[0] ==
                        int(r['destination'], 16) for r in rels))

        check(accepts(z) and not accepts(z[:-1]) and not accepts(z+b'\0'), 'length')
        for off in [0, len(z)-1]+[r['offset']+i for r in rels for i in range(4)]:
            bad = bytearray(z)
            bad[off] ^= 1
            check(not accepts(bytes(bad)), 'mutation')
            count += 1
    return count, frame['run_controls'](rec, t)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    data = (ROOT/h['base']['TARGET']).read_bytes()
    check(sha(data) == h['SHA'], 'target')
    t = frame['Target'](data)
    print('Linux x86-64 node #115', h['SHA'])
    rec = collect(t, 5)
    check(rec == collect(t, 5), 'repeated build')
    print('two builds agree', rec['unwind'])
    rec['eight_units'] = collect(t, 8)
    check([r['size'] for r in rec['eight_units'].values()] == [855, 351, 741, 445], 'eight CGUs')
    print('8 CGUs', {a: r['size'] for a, r in rec['eight_units'].items()})
    rows = rec['rows']
    for r in rows:
        print(r['start'], r['size'], 'raw', r['raw_equal_bytes'], 'fixed', r['non_relocation_bytes'],
              'fields', len(r['relocations']))
    print('distinct starts, object hashes, raw bodies', len(rows), len({r['source_sha256'] for r in rows}),
          sum(r['raw_equal'] for r in rows))
    print('raw fixed fields', sum(r['raw_equal_bytes'] for r in rows), sum(r['non_relocation_bytes'] for r in rows),
          sum(len(r['relocations']) for r in rows))
    check(len(rec['conflicts']) == 3, 'three conflicts')
    for conflict in rec['conflicts'].values():
        print('rejected placements', conflict['rejected_fields'])
    print('mismatched children', [(a, r['source_size'], r['target_size']) for a, r in rec['external_objects'].items()])
    print('byte and frame controls', controls(t, rec))
    path = HERE/'records.json'
    payload = (json.dumps(rec, indent=2, sort_keys=True)+'\n').encode()
    if args.write:
        path.write_bytes(payload)
    check(payload == path.read_bytes(), 'evidence drift')
    print('records.json', sha(payload))


if __name__ == '__main__':
    main()
