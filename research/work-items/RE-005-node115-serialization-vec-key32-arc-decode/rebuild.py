#!/usr/bin/env python3
"""RE-005: node #115 0x232dd30 (<Vec<{[u8; 32], Arc<T>}> as bincode_fork::Decode>::decode), 605 B.

Target: artifacts/node/115/hl-node
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301

  rebuild.py --check       verify committed bodies.bin against target .eh_frame FDE 0x232dd30..0x232df8d
  rebuild.py --rebuild     recompile offline from harness (reusing owned-element-decoders vendor) and require equal bytes
  rebuild.py --write       --rebuild, then write bodies.bin and records.json
  rebuild.py --negatives   verify 3 negative controls (1-CGU build, direct body without decode_vec_with_inline, corrupted body)

The captured binary is parsed as data, never executed.
"""
import argparse
import importlib.util
import json
import os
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
BASE_HARNESS = ITEMS / 'RE-005-node115-bincode-fork-owned-element-decoders/harness'
spec = importlib.util.spec_from_file_location(
    'u8x32_rebuild', ITEMS / 'RE-005-node115-serialization-newtype-u8x32-decode/rebuild.py')
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)
Obj, check, masked, read_va, sha, compare = base.Obj, base.check, base.masked, base.read_va, base.sha, base.compare

TARGET_VA = 0x232dd30
TARGET_LEN = 605
EXPECTED_DESTS = {
    29:  (4, 0x2cd7ac0, '<u64 as Decode>::decode'),
    175: (9, 0x64df480, 'GOT _rjem_malloc'),
    314: (4, 0x2e37230, '<KeyArc40 as Decode>::decode (node115-fp-re005-key32-arc-vec-2e37230)'),
    402: (9, 0x64e5028, 'GOT RawVec::grow_one'),
    493: (4, 0x22fdb10, 'drop_in_place<Vec<KeyArc40>> (node115-fde-twin-22fdb10)'),
    521: (2, 0x642e2a0, 'Location z_forks/bincode-fork/src/de/decoder.rs:93:13'),
    527: (9, 0x64df848, 'GOT panic_const_sub_overflow'),
    543: (9, 0x64df498, 'GOT raw_vec::handle_error'),
    564: (9, 0x64e4cb8, 'GOT Arc::drop_slow'),
    572: (9, 0x64df4c0, 'GOT panic_in_cleanup'),
    587: (4, 0x22fdb10, 'drop_in_place<Vec<KeyArc40>> (node115-fde-twin-22fdb10)'),
    595: (4, 0x63f0a50, 'PLT _Unwind_Resume'),
    601: (9, 0x64df4c0, 'GOT panic_in_cleanup'),
}


def build_variant(units: int = 16, inline_helper: bool = True) -> dict:
    (ROOT / 'work').mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / 'work') as tmp:
        h = Path(tmp) / 'harness'
        shutil.copytree(BASE_HARNESS, h)
        if inline_helper:
            blib = h / 'bincode_fork/src/lib.rs'
            bs = blib.read_text(encoding="utf-8")
            idx = bs.index('impl<T: Decode> Decode for Vec<T>')
            end_idx = bs.index('impl Decode for [u8; 20]', idx)
            bs = bs[:idx] + (HERE / 'harness/vec_decode_patch.rs').read_text(encoding="utf-8") + bs[end_idx:]
            blib.write_text(bs, encoding="utf-8")
        tlib = h / 'types_crate/src/lib.rs'
        tlib.write_text(tlib.read_text(encoding="utf-8") + (HERE / 'harness/key_arc40_patch.rs').read_text(encoding="utf-8"), encoding="utf-8")
        m = h / 'app/src/main.rs'
        ms = m.read_text(encoding="utf-8")
        ms = ms.replace('pub fn drops(a: Vec<Arcs16>,', 'pub fn drops(k40: Vec<KeyArc40Dir>, a: Vec<Arcs16>,')
        ms = ms.replace('drop(a);', 'drop(k40); println!("k"); drop(a);')
        ms = ms.replace('black_box(grow_host as *const ());', 'black_box(grow_host as *const ()); black_box(grow_host_40 as *const ());')
        ms = ms.replace(
            'let _ = black_box(<Vec<Arcs16Dir> as Decode>::decode(&mut dec));',
            'let _ = black_box(<Vec<Arcs16Dir> as Decode>::decode(&mut dec));\n    let _ = black_box(<Vec<KeyArc40Dir> as Decode>::decode(&mut dec));',
        )
        m.write_text(ms, encoding="utf-8")
        env = dict(os.environ, CARGO_TARGET_DIR=f'{tmp}/t', RUSTFLAGS='-C save-temps', CARGO_PROFILE_RELEASE_CODEGEN_UNITS=str(units))
        subprocess.run(['cargo', '+1.95.0', 'build', '--release', '--offline', '--locked', '--manifest-path', str(h / 'Cargo.toml')],
                       env=env, check=True, capture_output=True, text=True)
        hits = []
        for p in sorted(Path(tmp, 't/release/deps').glob('app-*.o')):
            raw = p.read_bytes()
            if raw[:4] != b'\x7fELF':
                continue
            obj = Obj(raw)
            for name, kind, sec, _, sz in obj.syms:
                if kind == 2 and sec and sz > 591 and 'bincode_fork..Decode' in name and 'Vec' in name:
                    s = obj.sh[sec]
                    hits.append(dict(symbol=name, body=obj.data[s[4]:s[4] + s[5]], relocations=obj.rel.get(sec, [])))
        check(len(hits) == 1, f'expected 1 Vec<KeyArc40Dir>::decode symbol, got {len(hits)}')
        return hits[0]


def fields(fn: dict) -> list[dict]:
    return [dict(offset=r['offset'], type=r['kind'], addend=r['addend'], width=4) for r in sorted(fn['relocations'], key=lambda x: x['offset'])]


def report(data, secs, rows, fn):
    ends = {q['start']: q['end'] for q in rows}
    labels = {w['start']: w['id'] for w in base.load_registry(ROOT)['windows'] if w.get('target') == 'node115'}
    body, rel = fn['body'], fields(fn)
    check(ends.get(TARGET_VA) == TARGET_VA + TARGET_LEN and len(body) == TARGET_LEN, 'FDE extent 0x232dd30 (605 B)')
    tgt = read_va(data, secs, TARGET_VA, TARGET_LEN)
    c = compare(body, tgt, rel)
    check(c['relocation_qualified'] and c['non_relocation_difference_offsets'] == [], 'non-relocation bytes equal')
    check(len(rel) == len(EXPECTED_DESTS), f'expected {len(EXPECTED_DESTS)} relocations, got {len(rel)}')
    rel_details = []
    for r in rel:
        dest = TARGET_VA + r['offset'] + 4 + struct.unpack_from('<i', tgt, r['offset'])[0]
        exp_kind, exp_dest, role = EXPECTED_DESTS[r['offset']]
        check(r['type'] == exp_kind and dest == exp_dest, f'reloc +{r["offset"]}: got ({r["type"]}, {dest:#x}) expected ({exp_kind}, {exp_dest:#x})')
        rel_details.append(dict(offset=r['offset'], type=r['type'], target_destination=hex(dest), registry_window=labels.get(dest), role=role))
    rec = dict(
        target=dict(path=base.TARGET, sha256=base.SHA256),
        rustc='1.95.0 (59807616e 2026-04-14)',
        profile='release (opt-level=3, lto=thin, overflow-checks=true, codegen-units=16, tikv-jemallocator 0.6.0)',
        records=[dict(
            function='vec_key_arc40_decode',
            start=TARGET_VA, end=TARGET_VA + TARGET_LEN, bytes=TARGET_LEN,
            raw_equal_bytes=c['raw_equal_bytes'], non_relocation_diffs=0,
            target_body_sha256=sha(tgt), source_offset=0, source_length=TARGET_LEN,
            source_body_sha256=sha(body), relocations=rel, relocation_details=rel_details,
            basis='Complete #115 .eh_frame FDE rebuilt with rustc 1.95.0 (opt-level=3, ThinLTO, 16 CGUs, tikv-jemallocator 0.6.0), '
                  'unlinked; all 13 relocations verified against target FDEs/GOT/PLT/Location, not placed',
        )],
        total=dict(windows=1, bytes=TARGET_LEN, raw_equal_bytes=c['raw_equal_bytes'], relocations=len(rel)),
    )
    return rec, body


def committed():
    return json.loads((HERE / 'records.json').read_text(encoding="utf-8")), (HERE / 'bodies.bin').read_bytes()


def check_committed(data, secs, rows, rec, blob):
    ends = {q['start']: q['end'] for q in rows}
    r = rec['records'][0]
    body = blob[r['source_offset']:r['source_offset'] + r['source_length']]
    check(ends.get(r['start']) == r['end'] and len(body) == r['bytes'], 'FDE extent')
    c = compare(body, read_va(data, secs, r['start'], r['bytes']), r['relocations'])
    check(sha(body) == r['source_body_sha256'] and c['relocation_qualified'], '0x232dd30 relocation-qualified')
    print(f"OK {r['start']:#x}..{r['end']:#x} {c['equal_non_relocation_bytes']}/{c['non_relocation_bytes']} "
          f"non-relocation B, {c['raw_equal_bytes']}/{c['bytes']} raw, {len(r['relocations'])} relocations")
    print('CHECK OK: 1 window, 605 B relocation-qualified')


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
        tgt = read_va(data, secs, TARGET_VA, TARGET_LEN)
        for label, units, inl in [('1_cgu', 1, True), ('no_inline_helper', 16, False)]:
            fn = build_variant(units=units, inline_helper=inl)
            n = min(TARGET_LEN, len(fn['body']))
            diff = sum(p != q for p, q in zip(masked(fn['body'], fn['relocations'])[:n], masked(tgt, fn['relocations'])[:n]))
            check(len(fn['body']) != TARGET_LEN or diff, f'negative {label} unexpectedly matched')
            print(f'NEGATIVE {label}: built {len(fn["body"])} B (target {TARGET_LEN} B), {diff} bytes differ in common prefix')
        rec, blob = committed()
        try:
            check_committed(data, secs, rows, rec, bytes([blob[0] ^ 1]) + blob[1:])
        except SystemExit as e:
            print('NEGATIVE corrupted body rejected:', e)
        else:
            raise SystemExit('FAIL: corrupted body accepted')
        return
    fn = build_variant(units=16, inline_helper=True)
    rec, blob = report(data, secs, rows, fn)
    if a.write:
        (HERE / 'records.json').write_text(json.dumps(rec, indent=1) + '\n', encoding="utf-8")
        (HERE / 'bodies.bin').write_bytes(blob)
    old, old_blob = committed()
    check(rec['records'][0]['source_body_sha256'] == old['records'][0]['source_body_sha256'] and blob == old_blob,
          'rebuild differs from committed outputs')
    print(f"REBUILD OK: 1 window, 605 B relocation-qualified ({rec['records'][0]['raw_equal_bytes']}/605 raw, 13 relocs)")


if __name__ == '__main__':
    main()
