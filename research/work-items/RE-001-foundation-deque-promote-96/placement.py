"""Place two x86-64 FDEs and their LSDAs using independently compiled unwind records."""
import argparse
import json
from pathlib import Path
import runpy
import struct

HERE = Path(__file__).resolve().parent
V = runpy.run_path(str(HERE/'census.py'))
check, sha, PACKET = V['check'], V['sha'], V['PACKET']
from byte_progress import compare_data

# Output addresses are the explicit link layout input. The .text code is
# independently checked by census.py. No target record bytes are source.
CIE = 0x103d604
LAYOUT = {
    V['START']: (0x10fdc84, 0x2137f8, 'rust-alloc'),
    V['SLICE']: (0x1116224, 0x2210d4, 'rust-core'),
}


def placed(unwind, fde, lsda, start):
    expected = bytearray.fromhex(unwind['fde'])
    links = []
    for offset, target, sign in [(4, CIE, -1), (8, start, 1), (17, lsda, 1)]:
        original, = struct.unpack_from('<i', expected, offset)
        check(original > 0 if offset == 4 else original == 0, 'object link')
        value = sign * (target - (fde + offset))
        if not -2**31 <= value < 2**31:
            raise ValueError(
                f"layout link at FDE+{offset} to {target:#x} does not fit "
                f"in signed 32 bits: {value}")
        struct.pack_into('<i', expected, offset, value)
        links.append(dict(offset=offset, width=4, target=target, original=original, value=value))
    return bytes(expected), links


def measure(t, archive):
    from elftools.elf.elffile import ELFFile
    check(sha(t.raw) == V['SHA'] == archive['target_sha256'], 'target digest')
    with (V['ROOT']/'artifacts/node/115/hl-node').open('rb') as stream:
        elf = ELFFile(stream)
        rels = {r['r_offset']: (r['r_info_type'], r['r_addend']) for r in
                elf.get_section_by_name('.rela.dyn').iter_relocations()}
    frames = {f['start']: f for f in V['eh_frame_records'](t.raw)[1]}
    source, records = bytearray(), []
    for start, (fde, lsda, dep) in LAYOUT.items():
        obj = archive['compiler']['definitions'][hex(start)]['unwind']
        f = frames[start]
        check((f['fde'], f['lsda'], f['cie']) == (fde, lsda, CIE), 'placement')
        V['unwind'](t, start, f, obj)
        placed_fde, links = placed(obj, fde, lsda, start)
        for key, address, body, fields, section in [
                ('fde', fde, placed_fde, links, '.eh_frame'),
                ('lsda', lsda, bytes.fromhex(obj['lsda']), [], '.gcc_except_table')]:
            n = len(body)
            base, _, size, _ = t.sec[section]
            check(base <= address and address+n <= base+size, 'section bounds')
            raw = t.read(address, n)
            stats = compare_data(body, raw, [], rels, address)
            check(stats['raw_equal'] and stats['relocation_bytes'] == 0, 'unwind mismatch')
            for j in range(n*8):
                bad = bytearray(body)
                bad[j//8] ^= 1 << (j%8)
                check(not compare_data(bad, raw, [], rels, address)['raw_equal'], 'mutation')
            for delta in (-1, 1):
                check(body != t.read(address+delta, n), 'shift')
            records.append(dict(section=section, key=key, address=address, size=n, dependency=dep,
                                function=start, source_offset=len(source), source_body_sha256=sha(body),
                                target_body_sha256=sha(raw), filled_fields=fields, comparison=stats))
            source.extend(body)
    return bytes(source), records


def registered(records, blob, evidence):
    code, info = (str(PACKET/n) for n in ('unwind.bin', 'placement.json'))
    windows = []
    for r in records:
        addr, n, kind = r['address'], r['size'], r['key']
        source = dict(path=code, encoding='binary', offset=r['source_offset'], length=n,
                      body_sha256=r['source_body_sha256'])
        basis = 'Full compiled FDE with three computed layout fields' if kind == 'fde' else (
            'Full unmodified exception table from the compiled function')
        windows.append(dict(
            id=f'node115-foundation-deque-96-{kind}-{addr:x}', target='node115',
            component='foundation', dependency=r['dependency'], section=r['section'],
            address=addr, size=n, target_body_sha256=r['target_body_sha256'],
            source_kind='rustc 1.95.0 unwind record with declared ELF placement',
            label=f'{kind.upper()} for 96-byte row function {r["function"]:#x}',
            boundary_basis=basis, source=source, evidence=info, relocations=None))
    return dict(windows=[], data_windows=windows, evidence_sha256={code: sha(blob), info: sha(evidence)})


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--write', action='store_true')
    ap.add_argument('--delta', type=Path)
    args = ap.parse_args()
    check(__debug__, 'assertions disabled')
    provider = runpy.run_path(str(HERE.parent/'RE-008-alt-state-decoders/census.py'))
    archive = (HERE/'census.json').read_bytes()
    blob, records = measure(provider['Target'](), json.loads(archive))
    evidence = (json.dumps(dict(target_sha256=V['SHA'], census_sha256=sha(archive), records=records),
                           indent=2)+'\n').encode()
    for name, body in [('unwind.bin', blob), ('placement.json', evidence)]:
        if args.write:
            (HERE/name).write_bytes(body)
        check((HERE/name).read_bytes() == body, 'data archive')
    if args.delta:
        args.delta.write_text(json.dumps(registered(records, blob, evidence), indent=2)+'\n')
    for r in records:
        print(hex(r['function']), r['key'], hex(r['address']), r['size'], 'bytes,',
              len(r['filled_fields'])*4, 'computed link bytes, rejected', r['size']*8, 'flips and 2 shifts')
    print('unwind.bin', sha(blob))
    print('placement.json', sha(evidence))


if __name__ == '__main__':
    main()
