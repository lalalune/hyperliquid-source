#!/usr/bin/env python3
"""Rebuild and verify 4 private-fork (z_forks) #115 FDEs (1,482 B, 0 non-reloc diffs).

Usage:
  verify.py            rebuild twice with rustc +1.95.0, compare, run all controls
  verify.py --static   verify committed bodies.bin, records.json, and byte-windows shard only
  verify.py --write    rebuild and rewrite bodies.bin, records.json, and research/byte-windows/zforks-wave5.json
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
HERE = Path(__file__).resolve().parent
TARGET_REL = 'artifacts/node/115/hl-node'
TARGET_SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
SHARD_REL = 'research/byte-windows/zforks-wave5.json'

sys.path.insert(0, str(ROOT / 'tools'))
from byte_progress import compare  # noqa: E402
from elf_index import sections  # noqa: E402
from fde_extents import fde_extents  # noqa: E402

TARGETS = [
    {
        'key': 'fee_history_collect',
        'id': 'node115-zforks-w5-2355610',
        'fork': 'z_forks/reth-rpc-eth-types',
        'location': 'src/fee_history.rs:34:28',
        'label': 'z_forks/reth-rpc-eth-types: fee_history.rs:34:28 SpecFromIterNested<TxGasAndReward>::from_iter (0x2355610)',
        'start': 0x2355610,
        'end': 0x23558F1,
        'symbol_needle': 'SpecFromIterNested',
    },
    {
        'key': 'rpc_err',
        'id': 'node115-zforks-w5-5bda990',
        'fork': 'z_forks/reth-rpc-server-types',
        'location': 'src/result.rs:143:18',
        'label': 'z_forks/reth-rpc-server-types: result.rs:143:18 rpc_err (0x5bda990)',
        'start': 0x5BDA990,
        'end': 0x5BDAABD,
        'symbol_needle': 'rpc_err',
    },
    {
        'key': 'kzg_g2_init_closure',
        'id': 'node115-zforks-w5-5bee150',
        'fork': 'z_forks/revm-precompile',
        'location': 'src/kzg_point_evaluation/blst.rs:80:17',
        'label': 'z_forks/revm-precompile: kzg_point_evaluation/blst.rs:80:17 OnceLock::get_or_init closure (0x5bee150)',
        'start': 0x5BEE150,
        'end': 0x5BEE22E,
        'symbol_needle': 'call_once_force',
    },
    {
        'key': 'kzg_g2_init_vtable_shim',
        'id': 'node115-zforks-w5-5bee3b0',
        'fork': 'z_forks/revm-precompile',
        'location': 'src/kzg_point_evaluation/blst.rs:80:17',
        'label': 'z_forks/revm-precompile: kzg_point_evaluation/blst.rs:80:17 FnOnce::call_once vtable shim (0x5bee3b0)',
        'start': 0x5BEE3B0,
        'end': 0x5BEE48E,
        'symbol_needle': 'vtable.shim',
    },
]

STUBS_FLAGS = [
    'rustc', '+1.95.0', '--edition=2024', '--crate-type=rlib', '--crate-name=stubs',
    '-Copt-level=3', '-Coverflow-checks=yes', '-Ccodegen-units=16', '-Crelocation-model=pie',
    'stubs.rs', '-o', 'libstubs.rlib',
]
PROBE_FLAGS = [
    'rustc', '+1.95.0', '--edition=2024', '--crate-type=bin', '--crate-name=p',
    '-Copt-level=3', '-Coverflow-checks=yes', '-Ccodegen-units=16', '-Clto=thin',
    '-Csave-temps', '-Clink-arg=-Wl,--unresolved-symbols=ignore-all',
    '--extern', 'stubs=libstubs.rlib', 'probe.rs', '-o', 'probe_bin',
]

SOURCE_CONTROLS = [
    (
        'rpc_err',
        '"serializing String can\'t fail"',
        '"serializing String can\'t fail!"',
    ),
    (
        'kzg_g2_init_closure',
        '"Failed to deserialize trusted setup G2 point"',
        '"Failed to deserialize trusted setup G2 point!"',
    ),
    (
        'fee_history_collect',
        'if self.tag >= 2 {',
        'if self.tag >= 3 {',
    ),
]


def _load_object_functions():
    spec = importlib.util.spec_from_file_location(
        'node115_std_census_helpers',
        ROOT / 'research/work-items/RE-002-node115-std-census/census.py',
    )
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.object_functions


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def load_target() -> tuple[bytes, dict[int, int], callable]:
    raw = (ROOT / TARGET_REL).read_bytes()
    got = sha256(raw)
    if got != TARGET_SHA256:
        raise RuntimeError(f'Target #115 SHA-256 mismatch: {got} != {TARGET_SHA256}')
    secs = sections(raw)
    fe = fde_extents(raw)
    rows = fe[1] if isinstance(fe, tuple) else (fe['fdes'] if isinstance(fe, dict) else fe)
    fdes = {r['start']: r['end'] for r in rows}

    def read_va(va: int, n: int) -> bytes:
        for s in secs:
            a, sz, off = s['address'], s['size'], s['offset']
            if a and a <= va < a + sz:
                return raw[off + (va - a):off + (va - a) + n]
        raise KeyError(f'VA {hex(va)} not mapped')

    return raw, fdes, read_va


def build_once(probe_text: str) -> dict[str, tuple[str, bytes, list[dict]]]:
    object_functions = _load_object_functions()
    with tempfile.TemporaryDirectory(prefix='zforks-w5-') as td:
        work = Path(td)
        (work / 'stubs.rs').write_text((HERE / 'stubs.rs').read_text(encoding='utf-8'), encoding='utf-8')
        (work / 'probe.rs').write_text(probe_text, encoding='utf-8')
        subprocess.run(STUBS_FLAGS, cwd=work, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        subprocess.run(PROBE_FLAGS, cwd=work, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        found: dict[str, tuple[str, bytes, list[dict]]] = {}
        for obj in sorted(work.glob('probe_bin.p.*.rcgu.o')):
            for names, code, rels, *_ in object_functions(obj.read_bytes()):
                masks = [
                    dict(offset=at, width=4, kind=kind, addend=addend)
                    for at, kind, addend, *_ in rels
                ]
                for t in TARGETS:
                    if t['key'] in found:
                        continue
                    if any(t['symbol_needle'] in n for n in names):
                        found[t['key']] = (names[0], code, masks)
        return found


def check_disjoint_from_other_shards() -> None:
    bw_dir = ROOT / 'research/byte-windows'
    for p in sorted(bw_dir.glob('*.json')):
        if p.name == Path(SHARD_REL).name:
            continue
        doc = json.loads(p.read_text(encoding='utf-8'))
        for w in doc.get('windows', []):
            ws = w.get('start', w.get('start_va'))
            we = w.get('end', w.get('end_va'))
            if isinstance(ws, str):
                ws = int(ws, 16)
            if isinstance(we, str):
                we = int(we, 16)
            for t in TARGETS:
                if not (we <= t['start'] or ws >= t['end']):
                    raise RuntimeError(f"Overlap between {t['id']} and {p.name}:{w.get('id')}")


def main(argv: list[str]) -> int:
    write_mode = '--write' in argv
    static_mode = '--static' in argv
    _, fdes, read_va = load_target()

    # Verify every target span is an exact complete #115 .eh_frame FDE.
    for t in TARGETS:
        if fdes.get(t['start']) != t['end']:
            raise RuntimeError(
                f"{t['key']}: {hex(t['start'])}..{hex(t['end'])} is not an exact #115 FDE (got {fdes.get(t['start'])})"
            )

    check_disjoint_from_other_shards()

    if static_mode:
        rec_doc = json.loads((HERE / 'records.json').read_text(encoding='utf-8'))
        bodies = (HERE / 'bodies.bin').read_bytes()
        shard = json.loads((ROOT / SHARD_REL).read_text(encoding='utf-8'))
        if rec_doc['target_sha256'] != TARGET_SHA256:
            raise RuntimeError('records.json target_sha256 mismatch')
        if len(rec_doc['records']) != len(TARGETS) or len(shard['windows']) != len(TARGETS):
            raise RuntimeError('record/window count mismatch')
        total_b = 0
        total_eq = 0
        for rec, win, t in zip(rec_doc['records'], shard['windows'], TARGETS):
            tbytes = read_va(t['start'], t['end'] - t['start'])
            code = bodies[rec['offset']:rec['offset'] + rec['length']]
            if sha256(code) != rec['body_sha256'] or sha256(tbytes) != rec['target_body_sha256']:
                raise RuntimeError(f"{t['key']}: body digest mismatch")
            comp = compare(code, tbytes, rec['relocations'])
            if not comp['relocation_qualified'] or comp['non_relocation_difference_offsets']:
                raise RuntimeError(f"{t['key']}: static compare failed: {comp}")
            if win['start'] != t['start'] or win['end'] != t['end'] or win['dependency'] != 'vendored-crates':
                raise RuntimeError(f"{t['key']}: shard entry mismatch")
            # Byte-flip negative control on first non-relocation byte
            masked = {i for r in rec['relocations'] for i in range(r['offset'], r['offset'] + r['width'])}
            flip_idx = next(i for i in range(len(code)) if i not in masked)
            bad = bytearray(code)
            bad[flip_idx] ^= 0x01
            if compare(bytes(bad), tbytes, rec['relocations'])['relocation_qualified']:
                raise RuntimeError(f"{t['key']}: byte-flip negative control failed")
            total_b += len(tbytes)
            total_eq += comp['equal_non_relocation_bytes']
        print(f'STATIC OK: {len(TARGETS)}/{len(TARGETS)} z_forks FDEs, {total_b} B ({total_eq}/{total_eq} non-reloc equal), 4/4 byte-flip controls rejected')
        return 0

    probe_text = (HERE / 'probe.rs').read_text(encoding='utf-8')
    b1 = build_once(probe_text)
    b2 = build_once(probe_text)

    bodies = bytearray()
    records = []
    windows = []
    total_b = 0
    total_eq = 0
    for idx, t in enumerate(TARGETS):
        sym1, code1, rels1 = b1[t['key']]
        _, code2, rels2 = b2[t['key']]
        if code1 != code2 or rels1 != rels2:
            raise RuntimeError(f"{t['key']}: non-deterministic rebuild")
        tbytes = read_va(t['start'], t['end'] - t['start'])
        if len(code1) != len(tbytes):
            raise RuntimeError(f"{t['key']}: len {len(code1)} != {len(tbytes)}")
        comp = compare(code1, tbytes, rels1)
        if not comp['relocation_qualified'] or comp['non_relocation_difference_offsets']:
            raise RuntimeError(f"{t['key']}: compare failed: {comp}")

        offset = len(bodies)
        bodies.extend(code1)
        rec = {
            'key': t['key'],
            'id': t['id'],
            'fork': t['fork'],
            'location': t['location'],
            'symbol': sym1,
            'start': t['start'],
            'end': t['end'],
            'start_hex': hex(t['start']),
            'end_hex': hex(t['end']),
            'offset': offset,
            'length': len(code1),
            'source_offset': offset,
            'source_body_sha256': sha256(code1),
            'body_sha256': sha256(code1),
            'target_body_sha256': sha256(tbytes),
            'relocations': rels1,
            'comparison': comp,
        }
        records.append(rec)
        windows.append({
            'id': t['id'],
            'label': t['label'],
            'component': 'foundation',
            'dependency': 'vendored-crates',
            'target': 'node115',
            'start': t['start'],
            'end': t['end'],
            'target_body_sha256': sha256(tbytes),
            'source': {
                'path': 'research/work-items/RE-002-i3929-zforks-byte-matches-wave5/bodies.bin',
                'encoding': 'binary',
                'offset': offset,
                'length': len(code1),
                'body_sha256': sha256(code1),
            },
            'source_kind': 'independent pure-std rustc 1.95.0 private-fork rebuild',
            'boundary_basis': 'Complete #115 .eh_frame FDE equals complete rustc 1.95.0 ThinLTO function outside relocation fields (zero external crates.io dependencies)',
            'evidence': 'research/work-items/RE-002-i3929-zforks-byte-matches-wave5/records.json',
            'relocations': {
                'path': 'research/work-items/RE-002-i3929-zforks-byte-matches-wave5/records.json',
                'pointer': ['records', idx, 'relocations'],
            },
        })
        total_b += len(tbytes)
        total_eq += comp['equal_non_relocation_bytes']
        print(
            f"MATCH {t['id']} ({t['fork']} {t['location']}): "
            f"{hex(t['start'])}..{hex(t['end'])} {len(tbytes)} B, "
            f"{comp['equal_non_relocation_bytes']}/{comp['non_relocation_bytes']} non-reloc equal "
            f"outside {len(rels1)} relocs"
        )

    # Run byte-flip negative controls (4/4)
    for rec in records:
        tbytes = read_va(rec['start'], rec['length'])
        code = bytes(bodies[rec['offset']:rec['offset'] + rec['length']])
        masked = {i for r in rec['relocations'] for i in range(r['offset'], r['offset'] + r['width'])}
        flip_idx = next(i for i in range(len(code)) if i not in masked)
        bad = bytearray(code)
        bad[flip_idx] ^= 0x01
        if compare(bytes(bad), tbytes, rec['relocations'])['relocation_qualified']:
            raise RuntimeError(f"byte-flip control failed for {rec['key']}")
    print('BYTE CONTROLS OK: 4/4 single-byte flips rejected')

    # Run source-mutation negative controls (3/3)
    for key, old, new in SOURCE_CONTROLS:
        assert old in probe_text, f'missing control target {old}'
        mut_found = build_once(probe_text.replace(old, new, 1))
        t = next(x for x in TARGETS if x['key'] == key)
        tbytes = read_va(t['start'], t['end'] - t['start'])
        _, mcode, mrels = mut_found[key]
        if len(mcode) == len(tbytes) and compare(mcode, tbytes, mrels)['relocation_qualified']:
            raise RuntimeError(f'source control failed for {key}')
        print(f'SOURCE CONTROL OK: {key} ({old!r} -> {new!r}) broke match')

    rec_doc = {
        'schema_version': 1,
        'issue': 3929,
        'requirement': 'RR-02',
        'target': TARGET_REL,
        'target_sha256': TARGET_SHA256,
        'rustc': '1.95.0',
        'stubs_flags': STUBS_FLAGS,
        'probe_flags': PROBE_FLAGS,
        'total_fdes': len(records),
        'total_bytes': total_b,
        'total_equal_non_relocation_bytes': total_eq,
        'records': records,
    }
    shard_doc = {
        'schema_version': 1,
        'windows': windows,
    }

    if write_mode:
        (HERE / 'bodies.bin').write_bytes(bytes(bodies))
        (HERE / 'records.json').write_text(json.dumps(rec_doc, indent=2) + '\n', encoding='utf-8')
        (ROOT / SHARD_REL).write_text(json.dumps(shard_doc, indent=2) + '\n', encoding='utf-8')
        print(f'WROTE bodies.bin ({len(bodies)} B), records.json, and {SHARD_REL}')
    else:
        if (HERE / 'bodies.bin').read_bytes() != bytes(bodies):
            raise RuntimeError('Committed bodies.bin differs from live deterministic rebuild')
        committed_rec = json.loads((HERE / 'records.json').read_text(encoding='utf-8'))
        if committed_rec != rec_doc:
            raise RuntimeError('Committed records.json differs from live rebuild')
        committed_shard = json.loads((ROOT / SHARD_REL).read_text(encoding='utf-8'))
        # A later packet may give a window a better body; it keeps this packet's row whole as prior_candidate.
        committed_shard['windows'] = [w.get('prior_candidate', w) for w in committed_shard['windows']]
        if committed_shard != shard_doc:
            raise RuntimeError(f'Committed {SHARD_REL} differs from live rebuild')

    print(f'ALL CHECKS PASSED: {len(records)}/4 z_forks FDEs ({total_b} B, {total_eq}/{total_eq} non-reloc equal), 2x deterministic rebuild, 4/4 byte controls, 3/3 source controls')
    return 0


if __name__ == '__main__':
    raise SystemExit(main(sys.argv[1:]))
