#!/usr/bin/env python3
"""MIT. RE-006: the cgu_a Slab::link twins of node #115, rebuilt from the ws-thinlto harness plus one file.

--generate   build the overlaid harness and rewrite windows.json + bodies.bin
--verify     re-derive both windows from bodies.bin + the target (default)
--rebuild    with --verify: also rebuild and require every committed body
--control    build the harness WITHOUT the overlay and require that neither target matches
--register   put the windows in research/byte-windows/fp-orderbook.json and pin the evidence digests

The base harness is read from RE-006-node115-orderbook-ws-thinlto, checked against that packet's
MANIFEST.sha256, copied to a temporary directory and overlaid with overlay/ext/src/lib.rs.
"""
import argparse
import hashlib
import importlib.util
import json
import shutil
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = next(p for p in HERE.parents if (p / 'artifacts/node/115/hl-node').is_file())
BASE = ROOT / 'research/work-items/RE-006-node115-orderbook-ws-thinlto'
SHARD = ROOT / 'research/byte-windows/fp-orderbook.json'
OVERLAY = 'ext/src/lib.rs'

spec = importlib.util.spec_from_file_location('obws_census_linka', BASE / 'census.py')
ws = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ws)
_build = ws.build
ws.HERE, ws.REL, ws.PREFIX = HERE, HERE.relative_to(ROOT).as_posix(), 'node115-re006-oblinka-'
ws.TARGETS = {
    '0x23cd2d0': {'symbol': 'link.*Slab.*4link17',
                  'label': 'Slab::link: put an order into its level queue, emit the New diff (0x2b8-byte events, cgu_a)'},
    '0x23cd700': {'symbol': 'link.*Slab.*4link17',
                  'label': 'Slab::link: put an order into its level queue, emit the New diff (0x2c8-byte events, cgu_a)'},
}


def copy_harness(dst, overlay=True):
    """Copy the digest-checked base harness to dst, optionally with this packet's overlay file."""
    for line in (BASE / 'MANIFEST.sha256').read_text().splitlines():
        digest, name = line.split(None, 1)
        name = name.removeprefix('./')
        if not name.startswith('harness/'):
            continue
        raw = (BASE / name).read_bytes()
        if hashlib.sha256(raw).hexdigest() != digest:
            raise SystemExit(f'base harness changed: {name}')
        out = dst / name
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_bytes(raw)
    if overlay:
        shutil.copyfile(HERE / 'overlay' / OVERLAY, dst / 'harness' / OVERLAY)


def build(target_dir, overlay=True):
    with tempfile.TemporaryDirectory(prefix='re006-linka-src-') as src:
        copy_harness(Path(src), overlay)
        ws.HERE = Path(src)
        try:
            return _build(target_dir)
        finally:
            ws.HERE = HERE


ws.build = build


def control():
    data, text, ends = ws.load_target()
    with tempfile.TemporaryDirectory(prefix='re006-linka-') as tmp:
        fns = build(tmp, overlay=False)
    for key, t in ws.TARGETS.items():
        s = int(key, 16)
        if ws.pick(fns, t['symbol'], ws.tbytes(data, text, s, ends[s])):
            raise SystemExit(f'FAIL: {key} matches without the overlay')
    for s in (0x58df360, 0x58df790):
        if not ws.pick(fns, 'link.*Slab.*4link17', ws.tbytes(data, text, s, ends[s])):
            raise SystemExit(f'FAIL: base harness no longer matches {s:#x}')
    print('PASS: without the overlay neither cgu_a target matches; both cgu_b twins do')


def register():
    rows = json.loads((HERE / 'windows.json').read_text())['windows']
    held = [r for r in ws.registry_rows() if not r['id'].startswith(ws.PREFIX)]
    if any(r['start'] < w['end'] and w['start'] < r['end'] for r in held for w in rows):
        raise SystemExit('a window overlaps an existing registration')

    def windows(doc):
        doc['windows'] = [w for w in doc['windows'] if not w['id'].startswith(ws.PREFIX)] + rows

    def evidence(doc):
        for name in ws.PINNED:
            doc['evidence_sha256'][f'{ws.REL}/{name}'] = ws.sha((HERE / name).read_bytes())
    ws.edit_json(SHARD, windows)
    ws.edit_json(ROOT / 'research/byte-windows.json', evidence)
    print(f'registered {len(rows)} windows in {SHARD.name}')


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    for flag in ('--generate', '--verify', '--rebuild', '--control', '--register'):
        ap.add_argument(flag, action='store_true')
    a = ap.parse_args()
    if a.generate:
        ws.generate()
    try:
        ws.verify(a.rebuild)
    except ValueError as exc:
        raise SystemExit(f'FAIL: {exc}')
    if a.control:
        control()
    if a.register:
        register()


if __name__ == '__main__':
    main()
