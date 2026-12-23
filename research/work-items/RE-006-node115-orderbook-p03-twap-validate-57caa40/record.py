"""Static comparison of the node 115 TWAP order validation 0x57caa40, its two copies 0x57ca550, 0x22e5c90 and its perp twin 0x57caf30.

ThinLTO .llvm.<hash> suffixes of promoted local symbols depend on the build directory; they are renumbered
per body in order of first use (.llvm.1, .llvm.2, ...), which keeps distinct copies distinct.
lib.rs is built as an rlib at 16 codegen units, main.rs links it with -Clto=thin -Csave-temps (rustc 1.95.0,
-Crelocation-model=pie). Two instances are compiled: mx_l::validate (state layout ExL) and mx_m::validate
(ExM, the same struct with the fields above +0x3a00 moved down by 0xb70), plus mx_l::validate_perp.
"""
import argparse
import json
import re
from pathlib import Path
import shutil
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-009-node115-abci-maintenance-identity'))
sys.path.insert(0, str(HERE.parents[2] / 'tools'))
from dispatch import ROOT, LocalData, Target, compare, operands, require, sha

TARGETS = {0x57CAA40: 'mx_l', 0x57CA550: 'mx_m', 0x22E5C90: 'mx_m', 0x57CAF30: 'perp'}
SIZES = {'mx_l': 1258, 'mx_m': 1258, 'perp': 1518}
OTHER = {'mx_l': 'mx_m', 'mx_m': 'mx_l', 'perp': 'mx_l'}
COMMON = ['+1.95.0', '--edition=2024', '-Copt-level=3', '-Coverflow-checks=true', '-Aunexpected_cfgs',
          '-Crelocation-model=pie']
TOKENS = ('8validate17h', '13validate_perp17h')


def build(out, lib, units=16):
    shutil.rmtree(out, ignore_errors=True)
    out.mkdir(parents=True)
    (out / 'lib.rs').write_text(lib)
    subprocess.run(['rustc', *COMMON, '--crate-type=rlib', '--crate-name', 'lib', '-Ccodegen-units=%d' % units,
                    '--out-dir', out, out / 'lib.rs'], cwd=ROOT, check=True, capture_output=True)
    subprocess.run(['rustc', *COMMON, '--crate-type=bin', '--crate-name', 'main', '-Clto=thin', '-Csave-temps',
                    '-L', out, '--extern', 'lib=%s' % (out / 'liblib.rlib'),
                    '-Clink-arg=-Wl,--unresolved-symbols=ignore-all', '--out-dir', out, HERE / 'main.rs'],
                   cwd=ROOT, check=True, capture_output=True)
    found = {}
    for file in sorted(out.glob('main.lib.lib.*.rcgu.o.rcgu.o')):
        obj = LocalData(file.read_bytes())
        strings = obj.read(obj.links(obj.symtab)[0])

        def name_at(offset):
            return strings[offset:strings.index(0, offset)].decode()

        for off, info, _, idx, value, size in obj.symbols:
            name = name_at(off)
            if info & 15 != 2 or not size or not any(t in name for t in TOKENS):
                continue
            require(value == 0 and size == obj.secs[idx]['size'], name)
            relocs = []
            for i, section in enumerate(obj.secs):
                if section['type'] != 4 or obj.links(i) != (obj.symtab, idx):
                    continue
                for pos, rinfo, add in struct.iter_unpack('<QQq', obj.read(i)):
                    o, _, _, index, _, _ = obj.symbols[rinfo >> 32]
                    ref = name_at(o) if o else obj.secs[index]['name']
                    relocs.append((dict(offset=pos, width=4, kind=rinfo & 0xFFFFFFFF, addend=add), ref))
            key = 'perp' if 'validate_perp' in name else 'mx_l' if '4mx_l' in name else 'mx_m'
            relocs = sorted(relocs, key=lambda r: r[0]['offset'])
            suffixes = {}
            for _, ref in relocs:
                m = re.search(r'[.]llvm[.][0-9]+$', ref)
                if m:
                    suffixes.setdefault(m.group(0), '.llvm.%d' % (len(suffixes) + 1))
            relocs = [(r, re.sub(r'[.]llvm[.][0-9]+$', lambda m: suffixes[m.group(0)], ref)) for r, ref in relocs]
            found[key] = (name, obj.read(idx), relocs)
    return found


def bind(target, start, native, relocs):
    decoded = operands(target.disassemble(start, native), start, start + len(native))
    require(set(decoded) == {r['offset'] for r, _ in relocs}, 'relocation offsets ' + hex(start))
    rows, seen = [], {}
    for r, ref in relocs:
        inst, va = decoded[r['offset']]
        dest = target.relative.get(va, va) if r['kind'] in (9, 41, 42) else va
        require(seen.setdefault(ref, dest) == dest, 'one source symbol, two destinations: ' + ref)
        rows.append(dict(offset=r['offset'], kind=r['kind'], instruction=hex(inst.address), source_symbol=ref,
                         effective_va=hex(va), destination=hex(dest)))
    print('  bindings', len(rows), 'fields', len(seen), 'source symbols', sorted(set(hex(v) for v in seen.values())))
    require(len(set(seen.values())) == len(seen), 'two source symbols share one destination ' + hex(start))
    return rows


def audit(out, write):
    target = Target()
    print('node 115', sha(target.data))
    lib = (HERE / 'lib.rs').read_text()
    found = build(out / 'main', lib)
    require(sorted(found) == ['mx_l', 'mx_m', 'perp'], 'three validate bodies')
    blob, offsets = b'', {}
    for key in ('mx_l', 'mx_m', 'perp'):
        offsets[key] = len(blob)
        blob += found[key][1]
    records = []
    for start, key in sorted(TARGETS.items(), key=lambda t: (t[1] == 'perp', -t[0])):
        name, body, relocs = found[key]
        native = target.body(start)
        require(len(native) == SIZES[key] == len(body), hex(start))
        fields = [r for r, _ in relocs]
        comparison = compare(body, native, fields)
        print(hex(start), key, len(body), sha(body), {k: v for k, v in comparison.items() if not isinstance(v, list)})
        require(comparison['relocation_qualified'], hex(start))
        other = OTHER[key]
        cross_row = None
        if len(found[other][1]) == len(native):
            cross = compare(found[other][1], native, [r for r, _ in found[other][2]])
            print('  cross-check with', other, 'equal non-relocation bytes', cross['equal_non_relocation_bytes'],
                  'of', cross['non_relocation_bytes'], 'qualified', cross['relocation_qualified'])
            require(not cross['relocation_qualified'], 'layouts must be distinguishable')
            cross_row = dict(body=other, equal_non_relocation_bytes=cross['equal_non_relocation_bytes'],
                             relocation_qualified=cross['relocation_qualified'])
        records.append(dict(start=start, end=start + SIZES[key], symbol=name, target_body_sha256=sha(native),
                            source_offset=offsets[key], source_length=len(body), source_body_sha256=sha(body),
                            relocations=fields, bindings=bind(target, start, native, relocs),
                            comparison=comparison,
                            cross_layout=cross_row))
    controls = []
    variants = [
        ('lib at 8 codegen units', lib, 8),
        ('lib at 32 codegen units', lib, 32),
        ('class test written with a bool flag: (row.kind < 3) | ex.k3',
         lib.replace('pub k3: u8,', 'pub k3: bool,').replace('u8::from(row.kind < 3) | ex.k3 != 0', '(row.kind < 3) | ex.k3'), 16),
        ('count loop with n.saturating_add(c) instead of add(n, c)',
         lib.replace('n = add(n, count_b(&d.twaps, *user));', 'n = n.saturating_add(count_b(&d.twaps, *user));'), 16),
        ('max notional owner passed as &None (promoted constant) instead of by value',
         lib.replace('owner: Option<[u8; 20]>', 'owner: &Option<[u8; 20]>').replace('max_ntl(dex, None, asset, 10)', 'max_ntl(dex, &None, asset, 10)'), 16),
        ('no Cell in the state (the state reference becomes noalias readonly)',
         lib.replace('            pub cell: core::cell::Cell<u64>,\n            _p0: [u8; 0x78],', '            _p0: [u8; 0x80],'), 16),
        ('perp size lookup computing the index before the pdi test',
         lib.replace('    let info = if pdi == meta.pdi { meta.universe.get((asset % 10_000) as usize) } else { None }.unwrap();', '    let idx = (asset % 10_000) as usize;\n    let info = if pdi == meta.pdi { meta.universe.get(idx) } else { None }.unwrap();'), 16),
    ]
    for label, src, units in variants:
        require(units != 16 or src != lib, label)
        got = build(out / ('ctl%d' % len(controls)), src, units)
        row = dict(control=label, body_bytes={k: len(v[1]) for k, v in sorted(got.items())},
                   qualified={hex(s): len(got[k][1]) == SIZES[k] and compare(got[k][1], target.body(s), [r for r, _ in got[k][2]])['relocation_qualified']
                              for s, k in sorted(TARGETS.items()) if k in got})
        print('control:', label, row['body_bytes'], row['qualified'])
        controls.append(row)
    result = dict(target_sha256=sha(target.data), records=records, controls=controls)
    for fname, data in (('bodies.bin', blob), ('compiled.json', (json.dumps(result, indent=2) + chr(10)).encode())):
        path = HERE / fname
        if write:
            path.write_bytes(data)
        require(path.read_bytes() == data, fname)
        print(fname, sha(data))


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--out', type=Path, required=True)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    audit(args.out.resolve(), args.write)
