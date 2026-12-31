"""Static #115 recording copy of the SendToEvmWithData key selector at 0x58c1ac0.

Reuses the central packet RE-010-node115-dispatch-low-evm-keys (bindings, field
validation, comparison) and changes only the context layout and the callers.
"""
import argparse
import importlib.util
import json
from pathlib import Path
import struct

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
CENTRAL = HERE.parent / 'RE-010-node115-dispatch-low-evm-keys'
spec = importlib.util.spec_from_file_location('evm_keys_central_115', CENTRAL / 'verify.py')
ek = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ek)
v, spot, check, read, sha = ek.v, ek.spot, ek.check, ek.read, ek.sha
START, SIZE = 0x58c1ac0, 438
CENTRAL_START = 0x23992e0
TIMED_START = 0x58c1900
ROUTER, ROUTER_END = 0x4e0fd10, 0x4e10079
WRAPPER, WRAPPER_END, WRAPPER_CALL = 0x553b0d0, 0x553b939, 0x553b655
# Displacements that differ from the central and timed copies (offset in body, central value, recording value).
LAYOUT = [(0x42ac, 0x4e1c), (0x7c0, 0x1330)]


def replay(elf, fdes, record, source):
    check(fdes[START] == START + SIZE and fdes[ROUTER] == ROUTER_END and
          fdes[WRAPPER] == WRAPPER_END, 'FDE bounds')
    router = read(elf, ROUTER, ROUTER_END - ROUTER)
    lea = router.index(bytes.fromhex('488d0d'))
    table = ROUTER + lea + 7 + struct.unpack('<i', router[lea+3:lea+7])[0]
    arm = table + struct.unpack('<i', read(elf, table + 75*4, 4))[0]
    check(ROUTER < arm < ROUTER_END and read(elf, arm, 7) == bytes.fromhex('4883c6084889fb')
          and v.dest(read(elf, arm+7, 5), arm+7, 1, 4) == START, 'router arm 75 call')
    check(v.dest(read(elf, WRAPPER_CALL, 5), WRAPPER_CALL, 1, 4) == START, 'wrapper call')
    target = read(elf, START, SIZE)
    fields = record['relocations']
    check(sha(source) == record['source_body_sha256'], 'source hash')
    ek.validate(source, record['compiled_start'], fields, 'compiled')
    ek.validate(target, START, fields, 'target')
    ek.verify_callees(elf, fdes, fields, ek.FIELDS)
    metrics = v.compare(source, target, fields)
    check(metrics['relocation_qualified'], 'non-relocation difference')
    # The central and timed copies differ from this one only in the two layout displacements.
    mask = set()
    for f in fields:
        mask.update(range(f['offset'], f['offset'] + 4))
    for other in (CENTRAL_START, TIMED_START):
        body = read(elf, other, SIZE)
        diff = [i for i in range(SIZE) if i not in mask and body[i] != target[i]]
        olds = set()
        for j in diff:
            for old, new in LAYOUT:
                for k in range(max(0, j-3), j+1):
                    if body[k:k+4] == struct.pack('<I', old) and target[k:k+4] == struct.pack('<I', new):
                        olds.add((k, old, new))
        covered = {k + n for k, _, _ in olds for n in range(4)}
        check(diff and set(diff) <= covered and {(o, n) for _, o, n in olds} == set(LAYOUT),
              'copy differs outside the layout displacements')
        record.setdefault('layout_differences', {})[hex(other)] = sorted(
            [k, hex(o), hex(n)] for k, o, n in olds)
    record.update(metrics, start=START, end=START+SIZE, target_body_sha256=sha(target),
                  target_hex=target.hex(), arm=arm, caller=arm+7, table=table,
                  wrapper_call=WRAPPER_CALL)
    return target


def controls(record, source, target):
    count = 0
    fields = record['relocations']
    for side, base, body in [('compiled', record['compiled_start'], source), ('target', START, target)]:
        for field in fields:
            bad = bytearray(body)
            bad[field['offset']] ^= 1
            try:
                ek.validate(bad, base, fields, side)
            except ValueError as err:
                check(str(err) == 'wrong destination', 'control failed for unrelated reason')
                count += 1
            else:
                raise ValueError('redirected call accepted')
    for old, new in LAYOUT:
        bad = bytes(source).replace(struct.pack('<I', new), struct.pack('<I', old))
        check(bad != source and not v.compare(bad, target, fields)['relocation_qualified'],
              'central layout accepted')
        count += 1
    return count


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--rebuild', action='store_true')
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    path = HERE / 'records.json'
    body_path = HERE / 'rebuilt.hex'
    if args.rebuild or args.write:
        record, source = ek.build(HERE)
        check((record, source) == ek.build(HERE), 'two builds differ')
        print('Two fresh offline builds agree on the function, fields and callee hashes.')
    else:
        record = json.loads(path.read_text())
        source = bytes.fromhex(body_path.read_text())
    blob = v.NODE.read_bytes()
    check(sha(blob) == v.SHA, 'node digest')
    fdes = {r['start']: r['end'] for r in v.eh_frame_records(blob)[1]}
    with v.NODE.open('rb') as handle:
        target = replay(ELFFile(handle), fdes, record, source)
    paths = [HERE / name for name in ('Cargo.toml', 'Cargo.lock', 'main.rs', 'venue/lib.rs', 'venue/Cargo.toml')]
    paths += [CENTRAL / 'verify.py', ek.SPOT / 'lookup/lib.rs', ek.SPOT / 'lookup/Cargo.toml',
              ek.SPOT / 'verify.py', spot.BASE]
    hashes = {str(p.relative_to(v.ROOT)): sha(p.read_bytes()) for p in paths}
    record.update(target_sha256=v.SHA, inputs=hashes, build=v.BUILD)
    print(HERE.name, v.SHA)
    print('raw equal', record['raw_equal_bytes'], '/', SIZE, 'non-relocation equal',
          record['equal_non_relocation_bytes'], '/', record['non_relocation_bytes'])
    for other, rows in record['layout_differences'].items():
        print('differs from', other, 'only at', rows)
    print('Rejected mutations:', controls(record, source, target))
    text = json.dumps(record, indent=2, sort_keys=True) + chr(10)
    if args.write:
        path.write_text(text)
        body_path.write_text(source.hex() + chr(10))
    check(text == path.read_text() and source.hex() + chr(10) == body_path.read_text(), 'packet drift')


if __name__ == '__main__':
    main()
