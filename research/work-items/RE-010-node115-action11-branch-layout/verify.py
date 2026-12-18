#!/usr/bin/env python3
"""RE-010 #3924: action 11 machine-block-placement residual, node #115.

Rebuild both partial wrappers and verify their exact 19-byte branch residual.
The accompanying CFG evidence identifies three 50/50 placement ties per copy.
These are not matched byte windows.

    verify.py           rebuild and compare with the committed files
    verify.py --write   regenerate rebuilt.hex, records.json and offline.log
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import shutil
import struct
import subprocess
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
ITEMS = ROOT / 'research' / 'work-items'


def load_mod(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


W2 = load_mod('wave2_link_base', ITEMS / 'RE-010-node115-timed-recording-wrappers-wave2' / 'verify.py')
W1 = load_mod('wave1_link_base', W2.W1_DIR / 'verify.py')
W4 = load_mod('wave4_link_base', ITEMS / 'RE-010-node115-timed-recording-wrappers-wave4' / 'verify.py')
X = W2.X
P = W2.P
COPIES = (('timed', 0), ('recording', 0xB70))
MACHINE_SINK = '-Cllvm-args=--machine-sink-split-probability-threshold=100'
FLAGS = [*W2.BASE_FLAGS, MACHINE_SINK]
FINALIZE_SLOT, FINALIZE_WRITER = 0x64E7A80, 0x469FE90
REQUEST = {'timed': 0x5611BD0, 'recording': 0x5611A20}
RESIDUAL = [267, 268, 269, 270, 271, 273, 274, 765, 766, 768,
            1029, 1030, 1031, 1032, 1033, 1035, 1036, 1037, 1038]
RESIDUAL_SOURCE = bytes.fromhex('751be95a01006675153e750ee97301000f1f40')
RESIDUAL_TARGET = bytes.fromhex('0f845b0100eb157440130f84740100eb080f1f')


def compile_copy(deps, shift: int, flags: list[str], finalize_hint: bool = True):
    """Build e2b_link from the pinned central source and established state layout.

    The request-side central cold_path hint is removed. Keeping the finalize-side
    hint is required for the 2,206-byte extent. It does not hide the residual.
    """
    depdir, eq_rlib, im_rlib, jem_rlib, evm = deps
    work = ROOT / 'work'
    work.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=work) as name:
        td = Path(name)
        shutil.copyfile(P('account-wrappers') / 'main.rs', td / 'main.rs')
        shutil.copyfile(P('validator-dispatch') / 'boundary.rs', td / 'boundary.rs')
        shutil.copyfile(W1.OTHER_RS, td / 'other.rs')
        for patch in (P('validator-dispatch') / 'handlers.patch',
                      P('link-staking-wrapper') / 'link.patch'):
            subprocess.run(['patch', '-s', '--fuzz=0', 'main.rs'], cwd=td,
                           input=patch.read_bytes(), check=True)
        source = (td / 'main.rs').read_text()
        hint = '                std::hint::cold_path();\n'
        if source.count(hint) != 2:
            raise ValueError('central cold_path hint count')
        if finalize_hint:
            head, sep, tail = source.rpartition(hint)
            source = head + tail
        else:
            source = source.replace(hint, '')
        old = '    if act.mode != 0 {'
        if source.count(old) != 1:
            raise ValueError('whole-return source count')
        source = source.replace(old, '    return if act.mode != 0 {', 1)
        source = W4.W3.edit_account(source)
        src, count = W2.shift_exchange(source, shift)
        if count != 1:
            raise ValueError(f'alias_override rewrite count {count}')
        (td / 'main.rs').write_text(src)
        (td / 'res_mod.rs').write_text(W1.RES_MOD_RS)
        subprocess.run(['rustc', '+1.95.0', '-O', '--edition=2021', '-Coverflow-checks=yes',
                        '--crate-type=lib', 'boundary.rs'], cwd=td, check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        subprocess.run(['rustc', '+1.95.0', *flags, '-L', f'dependency={depdir}',
                        '--extern', 'boundary=libboundary.rlib', '--extern', f'eq_lib={eq_rlib}',
                        '--extern', f'indexmap={im_rlib}', '--extern', f'tikv_jemallocator={jem_rlib}',
                        'main.rs'], cwd=td, check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return W2.extract_objects(evm, td, [('e2b_link17h', 11)], '*.rcgu.o')[11]


def expected_target(copy: str, rel: dict) -> int:
    symbol = rel['symbol']
    if '8boundary8finalize17h' in symbol:
        return FINALIZE_SLOT
    if 'main7request17h' in symbol:
        return REQUEST[copy]
    if '6check217h' in symbol:
        return {'timed': 0x5551540, 'recording': 0x5551920}[copy]
    if 'anon.' in symbol:
        return 0x6493B30
    matches = [va for key, va in W2.SHARED_HELPERS_COMMON.items() if key in symbol]
    if len(matches) == 1:
        return matches[0]
    raise ValueError(f'unclassified relocation {symbol}')


def verify_wrapper(img, copy: str, entry: dict, sym: str, body: bytes, rels: list[dict]) -> dict:
    """Require the observed partial signature; never mask local branch operands."""
    start, end = img.exact_fde(entry['wrapper'])
    if start != entry['wrapper'] or end - start != entry['size'] or len(body) != entry['size']:
        raise ValueError(f'{copy} 11: extent {start:#x}..{end:#x}, source {len(body)} bytes')
    target = bytes(img.blob[img.offset(start):img.offset(start) + entry['size']])
    relative = img.relative()
    handler_calls = W4.called_addresses(img, entry['handler'])
    masked, bound, seen = set(), [], set()
    for rel in rels:
        off = rel['offset']
        if rel['width'] != 4 or rel['addend'] != -4:
            raise ValueError(f'{copy} 11 +{off:#x}: unsupported relocation')
        masked.update(range(off, off + 4))
        got = start + off + 4 + struct.unpack_from('<i', target, off)[0]
        want = expected_target(copy, rel)
        if got != want:
            raise ValueError(f'{copy} 11 +{off:#x}: target {got:#x}, expected {want:#x}')
        if want == REQUEST[copy] and got not in handler_calls:
            raise ValueError(f'{copy} 11 +{off:#x}: request not called by listed handler')
        row = {key: rel[key] for key in ('offset', 'width', 'kind', 'addend', 'symbol')} | {'target_va': got}
        if got in relative:
            row['got_target_va'] = relative[got]
        if got == FINALIZE_SLOT and row.get('got_target_va') != FINALIZE_WRITER:
            raise ValueError(f'{copy} 11: finalize GOT destination')
        bound.append(row)
        seen.add('request' if want == REQUEST[copy] else 'finalize' if got == FINALIZE_SLOT else 'helper')
    if not {'request', 'finalize'} <= seen:
        raise ValueError(f'{copy} 11: missing link-staking callees: {seen}')
    bad = [i for i in range(len(target)) if i not in masked and body[i] != target[i]]
    source_residual = bytes(body[i] for i in RESIDUAL)
    target_residual = bytes(target[i] for i in RESIDUAL)
    if bad != RESIDUAL or source_residual != RESIDUAL_SOURCE or target_residual != RESIDUAL_TARGET:
        raise ValueError(f'{copy} 11: non-relocation residual changed: offsets {bad}, '
                         f'source {source_residual.hex()}, target {target_residual.hex()}')
    return {
        'id': f'node115-fp-action-dispatch-{copy}-wrapper-11-{start:x}',
        'label': f'PARTIAL action dispatch {copy} wrapper [11:link_staking_user] at {start:#x}',
        'copy': copy, 'index': 11, 'variant': entry['variant'], 'build_group': 'link-staking-wrapper',
        'symbol': sym, 'start': start, 'end': end, 'size': len(target),
        'target_body_sha256': hashlib.sha256(target).hexdigest(),
        'source_body_sha256': hashlib.sha256(body).hexdigest(),
        'raw_equal_bytes': sum(a == b for a, b in zip(body, target)),
        'non_reloc_equal_bytes': len(target) - len(masked) - len(bad),
        'non_reloc_total_bytes': len(target) - len(masked),
        'non_relocation_difference_offsets': bad,
        'relocation_qualified': False,
        'registered': False,
        'residual': 'three inverted local conditional-branch layouts; no byte-window credit',
        'relocations': bound,
    }


def difference(img, entry: dict, body: bytes, rels: list[dict]) -> str:
    if len(body) != entry['size']:
        return f'length {len(body)} against {entry["size"]}'
    off = img.offset(entry['wrapper'])
    target = bytes(img.blob[off:off + entry['size']])
    masked = {i for rel in rels for i in range(rel['offset'], rel['offset'] + 4)}
    bad = sum(i not in masked and body[i] != target[i] for i in range(len(target)))
    return f'{bad} bytes differ outside relocations'


def build_all(img):
    evm = W2.load_mod('evm_link_base', W1.EVM_DIR / 'verify.py')
    depdir, eq_rlib, im_rlib = W1.ensure_deps(evm)
    jem_rlib, = depdir.glob('libtikv_jemallocator-*.rlib')
    deps = (depdir, eq_rlib, im_rlib, jem_rlib, evm)
    entries = W2.load_entries()
    blob, records, lines = bytearray(), [], [f'node115 {X.SHA256}', 'flags ' + ' '.join(FLAGS)]
    for copy, shift in COPIES:
        sym, body, rels = compile_copy(deps, shift, FLAGS)
        rec = verify_wrapper(img, copy, entries[(copy, 11)], sym, body, rels)
        rec |= {'source_offset': len(blob), 'source_length': len(body)}
        blob += body
        records.append(rec)
        lines.append(f'PARTIAL {rec["id"]} {rec["start"]:#x}..{rec["end"]:#x} {len(body)} B '
                     f'nonrel-equal {rec["non_reloc_equal_bytes"]}/{rec["non_reloc_total_bytes"]} '
                     f'residual {len(rec["non_relocation_difference_offsets"])} B at {RESIDUAL}; '
                     f'{len(rels)} relocation targets bound; not registered')
    lines.append('controls (timed copy):')
    for name, flags, hint in (('without machine-sink option', W2.BASE_FLAGS, True),
                              ('without finalize cold_path hint', FLAGS, False)):
        sym, body, rels = compile_copy(deps, 0, flags, hint)
        lines.append(f'{name}: ' + difference(img, entries[('timed', 11)], body, rels))
    lines.append('2 partial FDEs, 4,412 B: 19 local-branch bytes differ per copy; '
                 'no relocation-qualified or registered window; no gate change')
    doc = {'schema_version': 1, 'target_sha256': X.SHA256, 'flags': FLAGS,
           'rustc': subprocess.check_output(['rustc', '+1.95.0', '--version'], text=True).strip(),
           'rebuilt_sha256': hashlib.sha256(blob).hexdigest(), 'records': records}
    return bytes(blob), doc, lines


verify_report = W4.verify_report


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument('--write', action='store_true')
    args = ap.parse_args()
    blob, doc, lines = build_all(X.load_image())
    out = {'rebuilt.hex': blob.hex() + '\n', 'records.json': json.dumps(doc, indent=1) + '\n',
           'offline.log': '\n'.join(lines) + '\n'}
    for name, text in out.items():
        if args.write:
            (HERE / name).write_text(text)
        elif name == 'records.json':
            changed = verify_report((HERE / name).read_bytes(), doc)
            if changed:
                print('Verified LLVM relocation suffix pairs', changed)
        elif (HERE / name).read_text() != text:
            raise SystemExit(f'{name} differs from the fresh build')
    print(lines[-1])


if __name__ == '__main__':
    main()
