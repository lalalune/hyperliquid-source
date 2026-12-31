#!/usr/bin/env python3
"""Compare a rebuilt decimal scaler with one node #115 FDE.

Default: check stored compiler output against the binary. --rebuild compiles the
harness again and requires the same bytes. --write regenerates records.json and
bodies.bin from a rebuild. The captured binary is read as data only. ELF parsing
is shared with the decimal text parser packet.
"""
import argparse
import json
import os
import struct
import subprocess
import sys
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
sys.path[:0] = [str(ROOT / 'tools'), str(PACKET.parent / 'RE-010-node115-l1-shared-decimal-fallback-byte-match')]
import byte_progress as bp  # noqa: E402
from fde_extents import eh_frame_records  # noqa: E402
from verify import BINARY, SHA256, Image, demangle, functions, need, rejected, sha  # noqa: E402

START, END, FUNCTION, CRATE = 0x421E9D0, 0x421ECB4, 'scale_decimal', 'l1_shared_scaler'
# Final destination of every call, keyed by compiled symbol.
CALLS = {
    'rust_decimal::ops::mul::mul_impl': 0x5C457A0,
    'rust_decimal::decimal::Decimal::round_dp_with_strategy': 0x5C442F0,
    'rust_decimal::ops::add::add_sub_internal': 0x5C46BB0,
    'rust_decimal::ops::cmp::cmp_impl': 0x5C456C0,
    'rust_decimal::decimal::Decimal::fract': 0x5C448A0,
    'build_mode::summary': 0x1560A40,
}
# Decimal::abs clears the sign bit and the unused flag bits of the first word.
ABS_MASK = bytes.fromhex('ffffff4f') + b'\xff' * 12


def _strict_object_pairs_224_0234(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def rebuild():
    target = Path(os.environ.get('L1_SCALER_TARGET_DIR', ROOT / 'work/target/l1-shared-scaler'))
    deps = target / 'release/deps'
    for old in deps.glob(f'{CRATE}-*'):
        old.unlink()
    env = {**os.environ, 'CARGO_TARGET_DIR': str(target), 'RUSTFLAGS': '-C save-temps'}
    subprocess.run(['cargo', '+1.95.0', 'build', '--release', '--offline', '--locked', '--manifest-path',
                    str(PACKET / 'harness/Cargo.toml')], env=env, check=True)
    found = {(body, json.dumps(rels)) for path in sorted(deps.glob(f'{CRATE}-*.rcgu.o'))
             for section, body, rels in functions(path) if demangle(section) == f'{CRATE}::{FUNCTION}'}
    need(len(found) == 1, f'{len(found)} candidate bodies')
    body, rels = found.pop()
    return body, json.loads(rels)


def destinations(image, relocations):
    """Resolve every masked operand in the target and check what it reaches."""
    out = []
    for r in relocations:
        need(r['addend'] == -4, 'unexpected addend')
        place = START + r['offset']
        va = place + 4 + struct.unpack('<i', image.read(place, 4))[0]
        row = {'offset': r['offset'], 'symbol': r['symbol'], 'target': va}
        if r['symbol'] == 'local data':
            need(image.read(va, 16) == ABS_MASK, 'absolute value mask differs')
        else:
            if r['kind'] == 9:
                row['resolved'] = image.relative.get(va)
            need(row.get('resolved', va) == CALLS[r['symbol']], f"{r['symbol']} reaches another function")
        out.append(row)
    need({r['symbol'] for r in out} == {*CALLS, 'local data'}, 'unexpected operands')
    return out


def compare(image, extents, end, body, relocations):
    need(extents.get(START) == end, 'window is not a complete FDE')
    need(len(body) == end - START, 'extent mismatch')
    row = bp.compare(body, image.read(START, end - START), relocations)
    need(row['relocation_qualified'], 'non-relocation bytes differ')
    return row, destinations(image, relocations)


def generate(image, extents, built):
    body, relocations = built
    row, targets = compare(image, extents, END, body, relocations)
    counts = {k: row[k] for k in ('raw_equal_bytes', 'relocation_bytes', 'equal_non_relocation_bytes',
                                  'non_relocation_bytes')}
    record = {'id': f'node115-fp-l1-scale-decimal-{START:x}', 'start': START, 'end': END, 'size': END - START,
              'label': 'decimal to integer units with three rounding modes', 'function': FUNCTION,
              'target_body_sha256': sha(image.read(START, END - START)),
              'source_offset': 0, 'source_body_sha256': sha(body), **counts,
              'relocations': relocations, 'destinations': targets}
    document = {'work_item': PACKET.name, 'component': 'l1-shared', 'target_sha256': SHA256,
                'coordinate_system': 'ELF64 linked virtual address',
                'compiler': subprocess.check_output(['rustc', '+1.95.0', '-V'], text=True).strip(),
                'window_count': 1, 'totals': {'size': END - START, **counts}, 'records': [record]}
    return body, json.dumps(document, indent=1) + '\n'


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--rebuild', action='store_true')
    parser.add_argument('--write', action='store_true')
    options = parser.parse_args()
    image = Image(BINARY.read_bytes())
    extents = {f['start']: f['end'] for f in eh_frame_records(image.data, image.sections)[1]}
    if options.rebuild or options.write:
        bodies, text = generate(image, extents, rebuild())
        if options.write:
            (PACKET / 'bodies.bin').write_bytes(bodies)
            (PACKET / 'records.json').write_text(text)
        need(bodies == (PACKET / 'bodies.bin').read_bytes(), 'rebuilt bytes differ from bodies.bin')
        need(text == (PACKET / 'records.json').read_text(), 'rebuilt records differ from records.json')
        print('rebuild reproduces bodies.bin and records.json')
    record, = json.loads((PACKET / 'records.json').read_text(), object_pairs_hook=_strict_object_pairs_224_0234)['records']
    bodies, rels = (PACKET / 'bodies.bin').read_bytes(), record['relocations']
    need((record['start'], record['end'], sha(bodies)) == (START, END, record['source_body_sha256']),
         'stored window or body digest differs')
    row, targets = compare(image, extents, END, bodies, rels)
    need(targets == record['destinations'] and row['raw_equal_bytes'] == record['raw_equal_bytes'],
         'stored record differs')
    swapped = [{**r, 'symbol': 'build_mode::summary'} if r['symbol'].endswith('fract') else r for r in rels]
    rejected(lambda: Image(image.data[:-1]), 'target digest')
    rejected(lambda: compare(image, extents, END, bytes([bodies[0] ^ 1]) + bodies[1:], rels), 'non-relocation')
    rejected(lambda: compare(image, extents, END, bodies, rels[1:]), 'non-relocation')
    rejected(lambda: compare(image, extents, END, bodies + b'\xcc', rels), 'extent')
    rejected(lambda: compare(image, extents, END + 12, bodies, rels), 'complete FDE')
    rejected(lambda: compare(image, extents, END, bodies, swapped), 'reaches another function')
    print(f"{START:#x}..{END:#x} {FUNCTION} {record['size']} B, raw {record['raw_equal_bytes']}, non-relocation "
          f"{record['equal_non_relocation_bytes']}/{record['non_relocation_bytes']}; 6 negative controls rejected")


if __name__ == '__main__':
    main()
