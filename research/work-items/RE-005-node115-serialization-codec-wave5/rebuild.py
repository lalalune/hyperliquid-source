#!/usr/bin/env python3
"""RE-005: four node #115 first-party serialization decoders, relocation-qualified (2,723 B).

Target: artifacts/node/115/hl-node
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301

  rebuild.py --check       compare committed compiled bodies with target FDE extents
  rebuild.py --rebuild     recompile harness/ with rustc 1.95.0 (zero external crates) and require identical outputs
  rebuild.py --write       --rebuild, then write bodies.bin and records.json
  rebuild.py --negatives   compare negative-control functions, cross-target mismatches, and a corrupted body

Bodies stay unlinked. Call destinations, .rodata/.data.rel.ro constants/jump tables, and .got
slots are read from the target and verified against .eh_frame / section bounds; none is placed, so
no raw-equal claim is made. The captured binary is parsed as data, never executed.
"""
import argparse
import importlib.util
import json
import os
import platform
import shutil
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
JEM_FLAGS = ['--edition=2024', '-Copt-level=3', '-Coverflow-checks=yes', '-Csymbol-mangling-version=v0']

# (program, key, target FDE, lib_cgu, bin_cgu, use_types_map)
WINDOWS = [
    ('map_decode',    'map_peers_decode',         0x4de6210, 4, 16, True),
    ('abci_greeting', 'abci_stream_greeting_dec', 0x2ceaf00, 4, 16, False),
    ('gossip_status', 'gossip_status_cgu1_dec',   0x2ce1730, 1, 16, False),
    ('gossip_status', 'gossip_status_cgu2_dec',   0x5aabd20, 1, 16, False),
]
NEGATIVES = [
    ('neg_map_decode',    'neg_map_decode',         0x4de6210, 4, 16, True),
    ('neg_abci_greeting', 'neg_abci_greeting',      0x2ceaf00, 4, 16, False),
    ('neg_gossip_status', 'neg_gossip_status',      0x2ce1730, 1, 16, False),
    ('neg_gossip_status', 'neg_gossip_status',      0x5aabd20, 1, 16, False),
    ('map_decode',        'map_peers_decode',       0x2ceaf00, 4, 16, True),
    ('abci_greeting',     'abci_stream_greeting_dec', 0x4de6210, 4, 16, False),
]
PC32, PLT32, GOTPCREL = 2, 4, 9
ALLOWED_GOT = ('_rjem_sdallocx', 'driftsort_main')


def _rustc_cmd() -> tuple[list[str], list[str]]:
    """Return (rustc_prefix, target_flags) working identically on Linux x86-64 and macOS arm64."""
    env_rustc = os.environ.get('RUSTC_195')
    if env_rustc and Path(env_rustc).is_file():
        cmd = [env_rustc]
    elif shutil.which('rustup'):
        try:
            p = subprocess.check_output(['rustup', 'which', 'rustc', '--toolchain', '1.95.0'], text=True).strip()
            cmd = [p]
        except Exception:
            cmd = ['rustc', '+1.95.0']
    else:
        cmd = ['rustc', '+1.95.0']
    if sys.platform != 'linux' or platform.machine() != 'x86_64':
        return cmd, ['--target=x86_64-unknown-linux-gnu']
    return cmd, []


def _classify(program: str, symbol: str, size: int) -> str | None:
    if program == 'map_decode' and 450 <= size <= 700 and 'Map' in symbol and 'decode' in symbol:
        return 'map_peers_decode'
    if program == 'neg_map_decode' and 450 <= size <= 700 and 'NegMap' in symbol and 'decode' in symbol:
        return 'neg_map_decode'
    if program == 'abci_greeting' and 700 <= size <= 1100 and 'AbciStreamGreeting' in symbol and 'decode' in symbol:
        return 'abci_stream_greeting_dec'
    if program == 'neg_abci_greeting' and 700 <= size <= 1100 and 'NegAbciStreamGreeting' in symbol and 'decode' in symbol:
        return 'neg_abci_greeting'
    if program == 'gossip_status' and 450 <= size <= 700 and 'GossipStatus' in symbol and 'decode' in symbol:
        return 'gossip_status_dec'
    if program == 'neg_gossip_status' and 450 <= size <= 700 and 'NegGossipStatus' in symbol and 'decode' in symbol:
        return 'neg_gossip_status'
    return None


def build(program: str, lib_cgu: int, bin_cgu: int, use_types_map: bool) -> dict[str, dict]:
    rustc_cmd, tgt_flags = _rustc_cmd()
    linker_flags = ['-Clinker=/usr/bin/true'] if tgt_flags else []
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)

        def run(extra_flags, *args):
            subprocess.run([*rustc_cmd, *tgt_flags, *extra_flags, *map(str, args)], check=True, capture_output=True, cwd=tmp)

        run(JEM_FLAGS, '--crate-type=rlib', '--crate-name=jem_shim', '-Cembed-bitcode=yes', '-Ccodegen-units=1',
            '-o', tmp / 'libjem_shim.rlib', HERE / 'harness/jem_shim.rs')
        if use_types_map:
            run(V0_FLAGS, '--crate-type=rlib', '--crate-name=bincode_fork', '-Clto=thin',
                '-o', tmp / 'libbincode_fork.rlib', HERE / 'harness/lib_decode.rs')
            run(V0_FLAGS, '--crate-type=rlib', '--crate-name=types_crate', '-Clto=thin',
                '--extern', f'bincode_fork={tmp}/libbincode_fork.rlib',
                '-o', tmp / 'libtypes_crate.rlib', HERE / 'harness/types_map.rs')
            externs = [
                '-L', f'dependency={tmp}',
                '--extern', f'jem_shim={tmp}/libjem_shim.rlib',
                '--extern', f'bincode_fork={tmp}/libbincode_fork.rlib',
                '--extern', f'types_crate={tmp}/libtypes_crate.rlib',
            ]
        else:
            run(V0_FLAGS, '--crate-type=rlib', '--crate-name=bincode_fork', '-Cembed-bitcode=yes', f'-Ccodegen-units={lib_cgu}',
                '-o', tmp / 'libbincode_fork.rlib', HERE / 'harness/lib_decode.rs')
            externs = [
                '--extern', f'jem_shim={tmp}/libjem_shim.rlib',
                '--extern', f'bincode_fork={tmp}/libbincode_fork.rlib',
            ]

        out_dir = tmp / 'out'
        out_dir.mkdir()
        run(V0_FLAGS, '--crate-type=bin', '--crate-name=l1', '-Clto=thin', f'-Ccodegen-units={bin_cgu}',
            '-Csave-temps', *linker_flags, *externs, '--out-dir', out_dir, HERE / f'harness/{program}.rs')

        out = {}
        for path in sorted(out_dir.glob('*.o')):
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
    for prog, key, va, lib_cgu, bin_cgu, use_types_map in WINDOWS:
        lookup_key = 'gossip_status_dec' if prog == 'gossip_status' else key
        fn = built_map[(prog, lib_cgu, bin_cgu, use_types_map)][lookup_key]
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
                check(sec in ('.text', '.rodata', '.data.rel.ro'), f'{key}+{r["offset"]} -> {dest:#x} unexpected section {sec}')
                other.append(dict(
                    offset=r['offset'],
                    target_destination=hex(dest),
                    section=sec,
                    operand='fn pointer in .text' if sec == '.text' else ('rodata constant/jump table' if sec == '.rodata' else 'metadata descriptor'),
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
        records.append(dict(
            function=key, attribution='first-party', codegen_units=bin_cgu,
            start=va, end=va + len(body), bytes=len(body),
            raw_equal_bytes=c['raw_equal_bytes'], non_relocation_diffs=0,
            target_body_sha256=sha(target), source_offset=len(blob), source_length=len(body),
            source_body_sha256=sha(body), relocations=rel, calls=calls, data_operands=other,
            basis=f'Complete #115 .eh_frame FDE rebuilt with rustc 1.95.0 (opt-level=3, ThinLTO, {bin_cgu} CGUs, v0 mangling, zero-dep jem_shim), '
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
        flags=V0_FLAGS + ['-Clto=thin', '--crate-type=bin'],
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
        for prog, key, va, lib_cgu, bin_cgu, use_types_map in NEGATIVES:
            k = (prog, lib_cgu, bin_cgu, use_types_map)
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
    for prog, _, _, lib_cgu, bin_cgu, use_types_map in WINDOWS:
        k = (prog, lib_cgu, bin_cgu, use_types_map)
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
