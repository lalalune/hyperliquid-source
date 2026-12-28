"""RE-005 offline cost, batch and io::Error drop comparison for node #115."""
import argparse
import json
from pathlib import Path
import runpy
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
shared = runpy.run_path(str(ROOT/'research/work-items/RE-005-node115-serialization-shared-blob/rebuild.py'))
base, frame, compare, check, sha, SHA = (shared[k] for k in ('base', 'frame', 'compare', 'check', 'sha', 'SHA'))
COST, BATCH, IO, TABLE = 0x5861e30, 0x5b569b0, 0x57e1970, 0x935e20
FREE = shared['prior']['FREE']
VARINT = (4, '10varint_u64', 0x5822850)
GOT = {0x64df4a0: 0x635de30, 0x64df520: 0x1681da0}
EDGES = {
    COST: [(4, 'batch', BATCH), (2, '.rodata.cost', TABLE), FREE, (4, '10release_io', IO)],
    BATCH: [(4, '12HeaderFields', 0x5829040), VARINT, VARINT,
            (2, 'anon.', 0x64bcb78), (9, 'panic_const_add_overflow', 0x64df520)],
    IO: [FREE] * 4 + [shared['prior']['RESUME']],
}


def build(lib, implicit=False):
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as directory:
        tmp = Path(directory)
        cmd = ['rustc', '+1.95.0', *base['FLAGS']]
        for name in ('batch.rs', 'model.rs'):
            (tmp/name).write_bytes((HERE/name).read_bytes())
        subprocess.run(cmd + ['--crate-name=size_model', '--crate-type=rlib', '-Cembed-bitcode=yes',
                              '-Ccodegen-units=1', 'model.rs'], cwd=tmp, check=True)
        cfg = ['--cfg', 'implicit'] if implicit else []
        subprocess.run(cmd + ['--crate-type=bin', '--emit=obj', '-Crelocation-model=pie',
                              '-Clto=thin', '-Ccodegen-units=16', '--extern',
                              'size_model=libsize_model.rlib', '--extern',
                              f'tikv_jemallocator={lib}', f'-Ldependency={lib.parent}',
                              *cfg, 'batch.rs'], cwd=tmp, check=True)
        funcs = frame['collect_objs'](tmp)
        built, arms = {}, []
        for va, token in [(COST, 'cost'), (BATCH, 'batch'), (IO, '10release_io')]:
            (obj, idx, symbol), = [f for f in funcs if f[2] == token or
                                  (va == IO and f[2].endswith(token))]
            if implicit:
                return len(obj.section(idx))
            fields = []
            for off, kind, add, ref in sorted(obj.rel[idx]):
                name, _, sec, _, _ = obj.syms[ref]
                name = name or obj.section_name(sec)
                fields.append(dict(offset=off, type=kind, width=4, addend=add, symbol=name))
                if name == '.rodata.cost':
                    check(va == COST and obj.section(sec) == bytes(32), 'table placeholders')
                    for pos, typ, disp, key in sorted(obj.rel[sec]):
                        _, _, dest, value, _ = obj.syms[key]
                        check(typ == 2 and dest == idx and pos == 4 * len(arms), 'table RELA')
                        arms.append(dict(offset=pos, addend=disp, type=typ, value=value,
                                         branch_offset=value + disp - pos))
            built[va] = obj.section(idx), symbol, fields, frame['extract_frame'](obj, idx)
        for i, child in [(0, BATCH), (3, IO)]:
            check(built[COST][2][i]['symbol'] == built[child][1], 'direct binding')
        return built, arms


def validate(va, body, target, rels):
    check(len(body) == len(target), 'extent')
    for r, (kind, token, dest) in zip(rels, EDGES[va], strict=True):
        i = r['offset']
        op = {2: b'\x48\x8d\x15', 4: b'\xe8', 9: b'\xff\x15'}[kind]
        if va == BATCH and kind == 2:
            op = b'\x48\x8d\x3d'
        if va == IO and i == 131:
            op = b'\xff\x25'
        check((r['type'], r['width'], r['addend']) == (kind, 4, -4) and token in r['symbol'], token)
        check(body[i-len(op):i+4] == op + bytes(4), 'unlinked operand')
        check(va + i + 4 + struct.unpack_from('<i', target, i)[0] == dest, 'destination')
    metrics = compare(body, target, rels)
    check(metrics['relocation_qualified'], 'unmasked mismatch')
    return metrics


def data(t, section, address, n):
    s = t.secs[section]
    i = address - s['address']
    check(0 <= i <= s['size'] - n, section)
    return t.data[s['offset'] + i:s['offset'] + i + n]


def dispatch(arms, raw):
    check(len(arms) == 8, 'tag count')
    destinations = [COST + arm['branch_offset'] for arm in arms]
    check([TABLE + n for n in struct.unpack('<8i', raw)] == destinations ==
          [0x5861e8b, 0x5861e8b, 0x5861e8b, 0x5861e9e, 0x5861e8b, 0x5861eb7,
           0x5861e8b, 0x5861e94], 'dispatch')
    return [hex(a) for a in destinations]


def report(t, built, arms):
    shared['qc']['slots'](t)
    section = t.secs['.rela.dyn']
    want = GOT | {0x64bcb78: 0x439c31}
    actual = {a: b for a, typ, b in struct.iter_unpack('<QQq', t.data[
        section['offset']:section['offset'] + section['size']]) if typ == 8 and a in want}
    check(actual == want, 'GOT and Location')
    location = data(t, '.rodata', 0x439c31, 37)
    check(location == b'z_forks/bincode-fork/src/enc/write.rs' and
          struct.unpack('<QII', data(t, '.data.rel.ro', 0x64bcb80, 16)) == (37, 78, 9), 'Location')
    caller = 0x4faef80
    check(base['calls'](t.body(caller, t.fdes[caller]['range']), caller)[0x4faf1bb] == COST, 'xref')
    raw = data(t, '.rodata', TABLE, 32)
    destinations = dispatch(arms, raw)
    rows, blob = [], bytearray()
    for va, edges in EDGES.items():
        body, sym, rels, unwind = built[va]
        target = t.body(va, t.fdes[va]['range'])
        check(t.table[va] == t.fdes[va]['fde'], 'extent')
        metrics = validate(va, body, target, rels)
        for typ, token, dest in edges:
            check(typ == 2 or token == '_Unwind_Resume' or GOT.get(dest, dest) in t.fdes, token)
        matches = sorted(hex(a) for a, f in t.fdes.items() if f['range'] == len(body) and
                         compare(body, t.body(a, len(body)), rels)['relocation_qualified'])
        rows.append(dict(start=hex(va), size=len(body), fde=hex(t.table[va]), symbol=sym, **unwind,
                         source_sha256=sha(body), target_sha256=sha(target), matches=matches,
                         offset=len(blob), **metrics, relocations=[
                             dict(r, destination=hex(a)) for r, (_, _, a) in zip(rels, edges)]))
        blob.extend(body)
    check(rows[0]['matches'] == [hex(COST)], 'cost twin')
    rec = dict(target=dict(path=base['TARGET'], sha256=SHA), windows=len(rows), rows=rows,
               caller=['0x4faef80', '0x4faf1bb'], table=hex(TABLE), raw_table=raw.hex(),
               table_relas=arms, destinations=destinations, location=[location.decode(), 78, 9],
               relative={hex(a): hex(b) for a, b in actual.items()})
    rec['unwind'] = frame['verify_records'](rec, t)
    return rec, bytes(blob)


def register(rec, blob):
    from vaults_registry_i3925 import upsert_windows, load
    path = str(HERE.relative_to(ROOT))
    evidence, source = path + '/records.json', path + '/bodies.bin'
    entries = []
    occupied = load()['windows']
    for index, label in enumerate(['batch cost with native error cleanup']):
        row = rec['rows'][index]
        va = int(row['start'], 16)
        key = f'node115-re005-batch-cleanup-{va:x}'
        end = va + row['size']
        check(not any(w['target'] == 'node115' and w['id'] != key and w['start'] < end and
                      w['end'] > va for w in occupied), 'overlapping window')
        entries.append(dict(
            id=key, component='serialization', target='node115', start=va, end=end,
            toolchain_condition='ThinLTO probe, 16 CGUs, native std::io::Error',
            label=f'bincode_fork {label} ({va:#x})',
            source_kind='first-party clean-room rebuild',
            boundary_basis='Complete #115 FDE with matching CFA and CIE, rustc 1.95.0 unlinked',
            target_body_sha256=row['target_sha256'], evidence=evidence,
            source=dict(path=source, encoding='binary', offset=row['offset'], length=row['size'],
                        body_sha256=row['source_sha256']),
            relocations=dict(path=evidence, pointer=['rows', index, 'relocations'])))
    print(upsert_windows(entries, 'research/byte-windows/fp-serialization.json',
                         {source: sha(blob), evidence: sha((ROOT/evidence).read_bytes())}))


def main():
    parser = argparse.ArgumentParser()
    for flag in ('write', 'register', 'controls'):
        parser.add_argument('--' + flag, action='store_true')
    parser.add_argument('--cache', type=Path, default=ROOT / 'work/re005-shared-blob')
    args = parser.parse_args()
    (ROOT/'work').mkdir(exist_ok=True)
    data = (ROOT/base['TARGET']).read_bytes()
    check(sha(data) == SHA, 'target digest')
    print('RE-005 #115', SHA)
    t = frame['Target'](data)
    lib = shared['allocator'](args.cache.resolve())
    built, arms = build(lib)
    rec, blob = report(t, built, arms)
    for row in rec['rows']:
        print(row['start'], row['size'], 'raw', row['raw_equal_bytes'], 'non-reloc',
              row['equal_non_relocation_bytes'], 'candidates', len(row['matches']))
    print(rec['unwind'])
    print('tag destinations', rec['destinations'])
    if args.controls:
        check(build(lib) == (built, arms), 'second build')
        alt = build(lib, True)
        check(alt != t.fdes[COST]['range'], 'implicit control')
        print('implicit drop', alt)
        for off in range(32):
            raw = bytearray.fromhex(rec['raw_table'])
            raw[off] ^= 1
            try:
                dispatch(arms, raw)
            except ValueError:
                continue
            raise ValueError('accepted corrupt jump table')
        print('32 table corruptions rejected')
        rejected = 0
        for va in EDGES:
            body, _, rels, _ = built[va]
            for off in range(len(body)):
                bad = bytearray(t.body(va, len(body)))
                bad[off] ^= 1
                try:
                    validate(va, body, bad, rels)
                except ValueError:
                    rejected += 1
                    continue
                raise ValueError('accepted corruption')
        print('unwind corruptions rejected', frame['run_controls'](rec, t))
        print('two builds identical,', rejected, 'corruptions rejected')
    if args.write:
        (HERE/'records.json').write_text(json.dumps(rec, indent=2) + '\n', encoding="utf-8")
        (HERE/'bodies.bin').write_bytes(blob)
    check(rec == json.loads((HERE/'records.json').read_text(encoding="utf-8")) and
          blob == (HERE/'bodies.bin').read_bytes(), 'committed outputs differ')
    if args.register:
        register(rec, blob)


if __name__ == '__main__':
    main()
