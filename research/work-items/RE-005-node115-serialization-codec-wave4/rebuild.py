#!/usr/bin/env python3
"""RE-005: three node #115 first-party serialization codec FDEs, relocation-qualified (1,955 B).

Target: artifacts/node/115/hl-node
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301

  rebuild.py --check       compare committed compiled bodies with target FDE extents
  rebuild.py --rebuild     recompile harness/ with rustc 1.95.0 (zero external crates) and require identical outputs
  rebuild.py --write       --rebuild, then write bodies.bin and records.json
  rebuild.py --negatives   compare negative-control functions, cross-target mismatches, and a corrupted body

Bodies stay unlinked. Call destinations, .rodata/.data.rel.ro constants/panic locations, and .got
slots are read from the target and verified against .eh_frame / section bounds; none is placed, so
no raw-equal claim is made. The captured binary is parsed as data, never executed.
"""
import argparse
import importlib.util
import json
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
ITEMS = ROOT / 'research/work-items'
spec = importlib.util.spec_from_file_location(
    'u8x32_rebuild', ITEMS / 'RE-005-node115-serialization-newtype-u8x32-decode/rebuild.py')
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)
Obj, check, masked, read_va, sha, compare = base.Obj, base.check, base.masked, base.read_va, base.sha, base.compare

V0_FLAGS = ['--edition=2021', '-Copt-level=3', '-Coverflow-checks=yes', '-Csymbol-mangling-version=v0']
LEGACY_FLAGS = ['--edition=2021', '-Copt-level=3', '-Coverflow-checks=yes']
JEM_FLAGS = ['--edition=2024', '-Copt-level=3', '-Coverflow-checks=yes']

# (mode, lib_src, lib_crate, program, key, target FDE, units_or_None, use_jem, use_v0)
WINDOWS = [
    ('peer', 'lib_decode', 'bincode_fork',  'peer_entry',    'peer_entry_cgu1_decode', 0x26e5710, 4,    True,  True),
    ('vec',  'lib_vec',    'bincode_model', 'enum_two_arcs', 'enum_two_arcs_vec',      0x4fb5ce0, 4,    False, True),
    ('etv',  'lib_etv',    'bincode_fork',  'mainbox_etv',   'mainbox_encode_to_vec',  0x5822c50, None, True,  False),
]
NEGATIVES = [
    ('peer', 'lib_decode', 'bincode_fork',  'neg_peer_entry',    'neg_peer_entry',    0x26e5710, 4,    True,  True),
    ('vec',  'lib_vec',    'bincode_model', 'neg_enum_two_arcs', 'neg_enum_two_arcs', 0x4fb5ce0, 4,    False, True),
    ('etv',  'lib_etv',    'bincode_fork',  'neg_mainbox_etv',   'neg_mainbox_etv',   0x5822c50, None, True,  False),
    ('vec',  'lib_vec',    'bincode_model', 'enum_two_arcs',     'enum_two_arcs_vec', 0x5822c50, 4,    False, True),
    ('etv',  'lib_etv',    'bincode_fork',  'mainbox_etv',       'mainbox_encode_to_vec', 0x4fb5ce0, None, True, False),
]
PC32, PLT32, GOTPCREL = 2, 4, 9
ALLOWED_GOT = ('panic_const_add_overflow', 'memcpy', '_Unwind_Resume', 'malloc', '_rjem_sdallocx', 'alloc_error_handler', 'handle_error')


def _classify(program: str, symbol: str, size: int) -> str | None:
    if program == 'peer_entry' and 'NodeIp' in symbol and 'PeerConnectionStatus' in symbol and 'decode' in symbol and size >= 300:
        return 'peer_entry_cgu1_decode'
    if program == 'neg_peer_entry' and 'NodeIp' in symbol and 'PeerConnectionStatus' in symbol and 'decode' in symbol and size >= 300:
        return 'neg_peer_entry'
    if program == 'enum_two_arcs' and size > 400 and ('EnumTwoArcs' in symbol or '2go' in symbol):
        return 'enum_two_arcs_vec'
    if program == 'neg_enum_two_arcs' and size > 400 and ('NegEnumTwoArcs' in symbol or 'go_neg_enum' in symbol):
        return 'neg_enum_two_arcs'
    if program == 'mainbox_etv' and 'encode_to_vec_ref' in symbol and size > 500:
        return 'mainbox_encode_to_vec'
    if program == 'neg_mainbox_etv' and 'encode_to_vec_ref' in symbol and size > 500:
        return 'neg_mainbox_etv'
    return None


def build(lib_src: str, lib_crate: str, program: str, units: int | None, use_jem: bool, use_v0: bool) -> dict[str, dict]:
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        flags = V0_FLAGS if use_v0 else LEGACY_FLAGS

        def run(extra_flags, *args):
            subprocess.run(['rustc', '+1.95.0', *extra_flags, *map(str, args)], check=True, capture_output=True, cwd=tmp)

        externs = []
        if use_jem:
            jem_flags = JEM_FLAGS + (['-Csymbol-mangling-version=v0'] if use_v0 else [])
            run(jem_flags, '--crate-type=rlib', '--crate-name=jem_shim', '-Cembed-bitcode=yes', '-Ccodegen-units=1',
                '-o', tmp / 'libjem_shim.rlib', HERE / 'harness/jem_shim.rs')
            externs += ['--extern', f'jem_shim={tmp}/libjem_shim.rlib']

        lib_cgu = 4 if (lib_src == 'lib_decode' and units == 4) else 1
        run(flags, '--crate-type=rlib', f'--crate-name={lib_crate}', '-Cembed-bitcode=yes', f'-Ccodegen-units={lib_cgu}',
            '-o', tmp / f'lib{lib_crate}.rlib', HERE / f'harness/{lib_src}.rs')
        externs += ['--extern', f'{lib_crate}={tmp}/lib{lib_crate}.rlib']

        bin_args = ['--crate-type=bin', f'--crate-name={program}', '-Clto=thin', '-Csave-temps']
        if units is not None:
            bin_args.append(f'-Ccodegen-units={units}')
        run(flags, *bin_args, *externs, '--out-dir', tmp, HERE / f'harness/{program}.rs')

        out = {}
        for path in sorted(tmp.glob(f'{program}.*.rcgu.o')):
            raw = path.read_bytes()
            if raw[:4] != b'\x7fELF':
                continue
            obj = Obj(raw)
            for name, kind, sec, _, size in obj.syms:
                if kind == 2 and sec and size:
                    key = _classify(program, name, size)
                    if key:
                        s = obj.sh[sec]
                        out[key] = dict(symbol=name, body=obj.data[s[4]:s[4] + s[5]], relocations=obj.rel.get(sec, []))
        return out


def fields(fn: dict) -> list[dict]:
    return [dict(offset=r['offset'], type=r['kind'], addend=r['addend'], width=4) for r in fn['relocations']]


def _section_name(secs, va: int) -> str | None:
    for s in secs:
        if s['address'] and s['address'] <= va < s['address'] + s['size']:
            return s['name']
    return None


def report(data, secs, rows, built_map):
    ends = {q['start']: q['end'] for q in rows}
    labels = {w['start']: w for w in base.load_registry(ROOT)['windows'] if w.get('target') == 'node115'}
    records, blob = [], b''
    for mode, lib_src, lib_crate, prog, key, va, units, use_jem, use_v0 in WINDOWS:
        fn = built_map[(lib_src, lib_crate, prog, units, use_jem, use_v0)][key]
        body, rel = fn['body'], fields(fn)
        check(ends.get(va) == va + len(body), f'{key}: FDE extent {va:#x} (built {len(body)} vs target {ends.get(va, 0) - va})')
        target = read_va(data, secs, va, len(body))
        c = compare(body, target, rel)
        check(c['relocation_qualified'], f'{key}: non-relocation bytes equal ({c})')
        calls, other = [], []
        for r, src in zip(rel, fn['relocations']):
            dest = va + r['offset'] + 4 + struct.unpack_from('<i', target, r['offset'])[0]
            if r['type'] == PLT32:
                sec = _section_name(secs, dest)
                check(dest in ends or sec in ('.plt', '.plt.sec'), f'{key}+{r["offset"]} -> {dest:#x} ({sec}) is an FDE or PLT entry')
                w = labels.get(dest)
                calls.append(dict(
                    offset=r['offset'],
                    target_destination=hex(dest),
                    registry_window=w['id'] if w else None,
                    section=sec,
                ))
            elif r['type'] == PC32:
                sec = _section_name(secs, dest)
                check(sec in ('.rodata', '.data.rel.ro'), f'{key}+{r["offset"]} -> {dest:#x} unexpected section {sec}')
                other.append(dict(
                    offset=r['offset'],
                    target_destination=hex(dest),
                    section=sec,
                    operand='rodata constant' if sec == '.rodata' else 'panic/metadata descriptor',
                ))
            else:
                check(r['type'] == GOTPCREL and any(t in src['symbol'] for t in ALLOWED_GOT),
                      f'{key}+{r["offset"]}: unexpected non-call reloc {r["type"]} {src["symbol"]}')
                sec = _section_name(secs, dest)
                check(sec == '.got', f'{key}+{r["offset"]} -> {dest:#x} expected .got, got {sec}')
                other.append(dict(
                    offset=r['offset'],
                    target_destination=hex(dest),
                    section=sec,
                    operand='GOT slot of ' + src['symbol'],
                ))
        cgu_desc = f'{units} CGUs' if units is not None else 'default 16 CGUs'
        mangle_desc = 'v0' if use_v0 else 'legacy'
        jem_desc = ', zero-dep jem_shim GlobalAlloc' if use_jem else ''
        records.append(dict(
            function=key, attribution='first-party', codegen_units=units or 16,
            mangling=mangle_desc,
            start=va, end=va + len(body), bytes=len(body),
            raw_equal_bytes=c['raw_equal_bytes'], non_relocation_diffs=0,
            target_body_sha256=sha(target), source_offset=len(blob), source_length=len(body),
            source_body_sha256=sha(body), relocations=rel, calls=calls, data_operands=other,
            basis=f'Complete #115 .eh_frame FDE rebuilt with rustc 1.95.0 (opt-level=3, ThinLTO, {cgu_desc}, {mangle_desc} mangling{jem_desc}), '
                  f'unlinked; {len(calls)} recorded calls and {len(other)} recorded data/GOT operands, not placed',
        ))
        blob += body
    total = dict(
        windows=len(records),
        bytes=len(blob),
        raw_equal_bytes=sum(r['raw_equal_bytes'] for r in records),
        relocations=sum(len(r['relocations']) for r in records),
    )
    return dict(
        target=dict(path=base.TARGET, sha256=base.SHA256),
        rustc='1.95.0 (59807616e 2026-04-14)',
        flags=['--edition=2021', '-Copt-level=3', '-Coverflow-checks=yes', '-Clto=thin', '--crate-type=bin'],
        external_crates=0,
        records=records,
        total=total,
    ), blob


def committed():
    return json.loads((HERE / 'records.json').read_text(encoding="utf-8")), (HERE / 'bodies.bin').read_bytes()


def check_committed(data, secs, rows, rec, blob):
    ends = {q['start']: q['end'] for q in rows}
    for r in rec['records']:
        body = blob[r['source_offset']:r['source_offset'] + r['source_length']]
        check(ends.get(r['start']) == r['end'] and len(body) == r['bytes'], f"{r['start']:#x} FDE extent")
        c = compare(body, read_va(data, secs, r['start'], r['bytes']), r['relocations'])
        check(sha(body) == r['source_body_sha256'] and c['relocation_qualified'], f"{r['start']:#x} relocation-qualified")
        print(f"OK {r['start']:#x}..{r['end']:#x} {c['equal_non_relocation_bytes']}/{c['non_relocation_bytes']} "
              f"non-relocation B, {c['raw_equal_bytes']}/{c['bytes']} raw, {len(r['relocations'])} relocations")
    print(f"CHECK OK: {rec['total']['windows']} windows, {rec['total']['bytes']} B relocation-qualified")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    g = ap.add_mutually_exclusive_group(required=True)
    for f in ('--check', '--rebuild', '--write', '--negatives'):
        g.add_argument(f, action='store_true')
    a = ap.parse_args()
    data, secs, rows = base.load_target()
    if a.check:
        check_committed(data, secs, rows, *committed())
        return
    if a.negatives:
        sizes = {q['start']: q['end'] - q['start'] for q in rows}
        built = {}
        for mode, lib_src, lib_crate, prog, key, va, units, use_jem, use_v0 in NEGATIVES:
            k = (lib_src, lib_crate, prog, units, use_jem, use_v0)
            if k not in built:
                built[k] = build(*k)
            fn = built[k][key]
            size, n = sizes[va], min(sizes[va], len(fn['body']))
            x = masked(fn['body'], fn['relocations'])[:n]
            y = masked(read_va(data, secs, va, size), fn['relocations'])[:n]
            diff = sum(p != q for p, q in zip(x, y))
            check(len(fn['body']) != size or diff, f'{key} must not match {va:#x}')
            print(f'NEGATIVE {key} vs {va:#x}: {len(fn["body"])} B (target {size} B), {diff} bytes differ in common prefix')
        rec, blob = committed()
        try:
            check_committed(data, secs, rows, rec, bytes([blob[0] ^ 1]) + blob[1:])
        except SystemExit as e:
            print('NEGATIVE corrupted body rejected:', e)
        else:
            raise SystemExit('FAIL: corrupted body accepted')
        return
    built = {}
    for mode, lib_src, lib_crate, prog, _, _, units, use_jem, use_v0 in WINDOWS:
        k = (lib_src, lib_crate, prog, units, use_jem, use_v0)
        if k not in built:
            built[k] = build(*k)
    rec, blob = report(data, secs, rows, built)
    if a.write:
        (HERE / 'records.json').write_text(json.dumps(rec, indent=1) + '\n', encoding="utf-8")
        (HERE / 'bodies.bin').write_bytes(blob)
    old, old_blob = committed()
    key = lambda d: [{k: v for k, v in r.items() if k not in ('calls', 'data_operands')} for r in d['records']]
    check(key(rec) == key(old) and blob == old_blob, 'rebuild differs from committed outputs')
    for r in rec['records']:
        print(f"REBUILT {r['function']} {r['start']:#x} {r['bytes']} B ({r['attribution']}): "
              + ', '.join(f"+{c['offset']}->{c['target_destination']}({c['registry_window']})" for c in r['calls']))
    print(f"REBUILD OK: {rec['total']['windows']} windows, {rec['total']['bytes']} B relocation-qualified")


if __name__ == '__main__':
    main()
