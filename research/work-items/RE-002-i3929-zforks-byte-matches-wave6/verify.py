#!/usr/bin/env python3
"""Rebuild and verify z_forks/reth-ethereum-forks 0x5bd51a0 (1,224 B) + BTree search 0x35bdb30 (240 B).

Usage:
  verify.py            rebuild twice with rustc +1.95.0, compare, run all controls
  verify.py --static   verify committed bodies.bin, records.json, and byte-windows shard only
  verify.py --write    rebuild and rewrite bodies.bin, records.json, and research/byte-windows/zforks-wave6.json
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
HERE = Path(__file__).resolve().parent
TARGET_REL = 'artifacts/node/115/hl-node'
TARGET_SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
SHARD_REL = 'research/byte-windows/zforks-wave6.json'

sys.path.insert(0, str(ROOT / 'tools'))
from byte_progress import compare  # noqa: E402
from elf_index import sections  # noqa: E402
from fde_extents import fde_extents  # noqa: E402
from packet_files import unchanged  # noqa: E402

TARGETS = [
    {
        'key': 'btree_search_str_forkcondition',
        'id': 'node115-zforks-w6-35bdb30',
        'fork': 'alloc::collections::btree::search',
        'dependency': 'rust-alloc',
        'location': 'alloc::collections::btree::search::<&str, ForkCondition>',
        'label': 'alloc::collections::btree::search::<&str, ForkCondition> (0x35bdb30)',
        'start': 0x35BDB30,
        'end': 0x35BDC20,
        'symbol_needle': 'btree6search',
    },
    {
        'key': 'chain_hardforks_insert',
        'id': 'node115-zforks-w6-5bd51a0',
        'fork': 'z_forks/reth-ethereum-forks',
        'dependency': 'vendored-crates',
        'location': 'src/hardforks/mod.rs:150:20',
        'label': 'z_forks/reth-ethereum-forks: hardforks/mod.rs:150:20 ChainHardforks::insert (0x5bd51a0)',
        'start': 0x5BD51A0,
        'end': 0x5BD5668,
        'symbol_needle': 'ChainHardforks6insert',
    },
]

CORE_FLAGS = [
    'rustc', '+1.95.0', '--edition=2024', '--crate-type=rlib', '--crate-name=ef_core',
    '-Copt-level=3', '-Coverflow-checks=yes', '-Ccodegen-units=16',
    'ef_core.rs', '-o', 'libef_core.rlib',
]
MAIN_FLAGS = [
    'rustc', '+1.95.0', '--edition=2024', '--crate-type=bin', '--crate-name=ef',
    '-Copt-level=3', '-Coverflow-checks=yes', '-Ccodegen-units=16', '-Clto=thin',
    '-Csave-temps', '-Clink-arg=-Wl,--unresolved-symbols=ignore-all',
    '--extern', 'ef_core=libef_core.rlib', 'ef_main.rs', '-o', 'ef_bin',
]

SOURCE_CONTROLS = [
    (
        'chain_hardforks_insert',
        'ef_main.rs',
        '.position(|(_, c)| *c > condition)',
        '.position(|(_, c)| *c >= condition)',
    ),
    (
        'chain_hardforks_insert',
        'ef_core.rs',
        '        if acc == 0 {',
        '        if acc != 0 {',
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


def load_target():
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


def build_once(core_text: str, main_text: str) -> dict[str, tuple[str, bytes, list[dict]]]:
    object_functions = _load_object_functions()
    with tempfile.TemporaryDirectory(prefix='zforks-w6-') as td:
        work = Path(td)
        (work / 'ef_core.rs').write_text(core_text, encoding='utf-8')
        (work / 'ef_main.rs').write_text(main_text, encoding='utf-8')
        subprocess.run(CORE_FLAGS, cwd=work, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        subprocess.run(MAIN_FLAGS, cwd=work, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        found: dict[str, tuple[str, bytes, list[dict]]] = {}
        for obj in sorted(work.glob('ef_bin.ef.*.rcgu.o')):
            for names, code, rels, *_ in object_functions(obj.read_bytes()):
                masks = [
                    dict(offset=at, width=4, kind=kind, addend=addend)
                    for at, kind, addend, *_ in rels
                ]
                for t in TARGETS:
                    if any(t['symbol_needle'] in n for n in names):
                        found.setdefault(t['key'], []).append((names[0], code, masks))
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
            if win['start'] != t['start'] or win['end'] != t['end'] or win['dependency'] != t['dependency']:
                raise RuntimeError(f"{t['key']}: shard entry mismatch")
            masked = {i for r in rec['relocations'] for i in range(r['offset'], r['offset'] + r['width'])}
            flip_idx = next(i for i in range(len(code)) if i not in masked)
            bad = bytearray(code)
            bad[flip_idx] ^= 0x01
            if compare(bytes(bad), tbytes, rec['relocations'])['relocation_qualified']:
                raise RuntimeError(f"{t['key']}: byte-flip negative control failed")
            total_b += len(tbytes)
            total_eq += comp['equal_non_relocation_bytes']
        print(f'STATIC OK: {len(TARGETS)}/{len(TARGETS)} FDEs, {total_b} B ({total_eq}/{total_eq} non-reloc equal), 2/2 byte-flip controls rejected')
        return 0

    core_text = (HERE / 'ef_core.rs').read_text(encoding='utf-8')
    main_text = (HERE / 'ef_main.rs').read_text(encoding='utf-8')
    b1 = build_once(core_text, main_text)
    b2 = build_once(core_text, main_text)

    bodies = bytearray()
    records = []
    windows = []
    total_b = 0
    total_eq = 0
    for idx, t in enumerate(TARGETS):
        tbytes = read_va(t['start'], t['end'] - t['start'])
        cands1 = b1[t['key']]
        cands2 = b2[t['key']]
        if cands1 != cands2:
            raise RuntimeError(f"{t['key']}: non-deterministic rebuild")
        picked = None
        for sym1, code1, rels1 in cands1:
            if len(code1) == len(tbytes):
                comp = compare(code1, tbytes, rels1)
                if comp['relocation_qualified'] and not comp['non_relocation_difference_offsets']:
                    picked = (sym1, code1, rels1, comp)
                    break
        if picked is None:
            raise RuntimeError(f"{t['key']}: no relocation-qualified match among {len(cands1)} candidates")
        sym1, code1, rels1, comp = picked

        offset = len(bodies)
        bodies.extend(code1)
        rec = {
            'key': t['key'],
            'id': t['id'],
            'fork': t['fork'],
            'dependency': t['dependency'],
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
            'dependency': t['dependency'],
            'target': 'node115',
            'start': t['start'],
            'end': t['end'],
            'target_body_sha256': sha256(tbytes),
            'source': {
                'path': 'research/work-items/RE-002-i3929-zforks-byte-matches-wave6/bodies.bin',
                'encoding': 'binary',
                'offset': offset,
                'length': len(code1),
                'body_sha256': sha256(code1),
            },
            'source_kind': 'independent pure-std rustc 1.95.0 private-fork rebuild',
            'boundary_basis': 'Complete #115 .eh_frame FDE equals complete rustc 1.95.0 ThinLTO function outside relocation fields (zero external crates.io dependencies)',
            'evidence': 'research/work-items/RE-002-i3929-zforks-byte-matches-wave6/records.json',
            'relocations': {
                'path': 'research/work-items/RE-002-i3929-zforks-byte-matches-wave6/records.json',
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

    for rec in records:
        tbytes = read_va(rec['start'], rec['length'])
        code = bytes(bodies[rec['offset']:rec['offset'] + rec['length']])
        masked = {i for r in rec['relocations'] for i in range(r['offset'], r['offset'] + r['width'])}
        flip_idx = next(i for i in range(len(code)) if i not in masked)
        bad = bytearray(code)
        bad[flip_idx] ^= 0x01
        if compare(bytes(bad), tbytes, rec['relocations'])['relocation_qualified']:
            raise RuntimeError(f"byte-flip control failed for {rec['key']}")
    print('BYTE CONTROLS OK: 2/2 single-byte flips rejected')

    for key, fname, old, new in SOURCE_CONTROLS:
        c2 = core_text.replace(old, new, 1) if fname == 'ef_core.rs' else core_text
        m2 = main_text.replace(old, new, 1) if fname == 'ef_main.rs' else main_text
        assert (c2 != core_text) or (m2 != main_text), f'control not applied: {old}'
        mut_found = build_once(c2, m2)
        t = next(x for x in TARGETS if x['key'] == key)
        tbytes = read_va(t['start'], t['end'] - t['start'])
        for _, mcode, mrels in mut_found.get(key, []):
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
        'core_flags': CORE_FLAGS,
        'main_flags': MAIN_FLAGS,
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
        if json.loads((HERE / 'records.json').read_text(encoding='utf-8')) != rec_doc:
            raise RuntimeError('Committed records.json differs from live rebuild')
        os.chdir(ROOT)
        if not unchanged(SHARD_REL, json.dumps(shard_doc).encode()):  # a later comparison may replace a row and keeps it
            raise RuntimeError(f'Committed {SHARD_REL} differs from live rebuild')

    print(f'ALL CHECKS PASSED: {len(records)}/2 FDEs ({total_b} B, {total_eq}/{total_eq} non-reloc equal), 2x deterministic rebuild, 2/2 byte controls, 2/2 source controls')
    return 0


if __name__ == '__main__':
    raise SystemExit(main(sys.argv[1:]))
