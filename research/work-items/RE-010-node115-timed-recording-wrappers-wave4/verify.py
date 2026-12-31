#!/usr/bin/env python3
"""RE-010 #3924: ten more timed and recording action entry wrappers (wave 4), node #115.

Actions 34, 53, 54, 62 and 91. Builds the central-wrapper sources with one
change, an explicit return of the handler result, and compares complete FDEs.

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
import sys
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


W3 = load_mod('wave3_base', ITEMS / 'RE-010-node115-timed-recording-wrappers-wave3' / 'verify.py')
X, W1, W2, FLAGS = W3.X, W3.W1, W3.W2, W3.FLAGS
COPIES = W3.COPIES
SIGNER = ITEMS / 'RE-010-node115-signer-and-transfer-handlers'

# Callees inlined with the handler bodies. The ones marked in HANDLER_CALLEES
# must also be called by the separate handler FDE that the inventory lists.
CALLEES = {
    'timed': {'delegate': 0x55F3D50, 'decode': 0x5258E50, 'convert': 0x5610F90, 'approve': 0x55F43A0,
              'deposit': 0x55FBFE0, 'parse_fee': 0x64E50C8},
    'recording': {'delegate': 0x55F4020, 'decode': 0x5258E50, 'convert': 0x5610500, 'approve': 0x55F4580,
                  'deposit': 0x55FBC70, 'parse_fee': 0x64E50C8},
}
CHOOSE = {62: 0x59D9710, 91: 0x5434C30}
HANDLER_CALLEES = {34: ('delegate',), 53: ('decode', 'convert'), 54: ('parse_fee', 'approve')}
GOT_SLOTS = {'parse_fee': 0x421E240}


def once(src: str, old: str, new: str) -> str:
    if src.count(old) != 1:
        raise ValueError(f'expected one occurrence, found {src.count(old)}: {old[:60]}')
    return src.replace(old, new)


def edit_return(src: str) -> str:
    return once(src, '            $sink\n        }', '            return $sink;\n        }')


def signer_inputs(shift: int) -> dict[str, bytes]:
    src, n = W2.shift_exchange((SIGNER / 'main.rs').read_text(), shift)
    if n != 1:
        raise ValueError(f'alias_override rewrite {n}')
    src = once(src, 'fn main() {', (HERE / 'delegate.rs').read_text() + '\nfn main() {')
    src = once(src, '    let u = User([1; 20]);\n', '''    let u = User([1; 20]);
    let _ = black_box(route_34(&mut ex, &u, &black_box(Delegate {
        prefix: [0; 4], amount: 1, pad: [0; 8], dest: u, flag: 0, remove: 0,
    })));
''')
    return {'main.rs': src.encode(), 'rates.rs': (SIGNER / 'rates.rs').read_bytes()}


GROUPS = [
    ('signer-and-transfer-handlers', signer_inputs, {'route_34': 34, 'route_53': 53, 'route_54': 54}),
    ('fallible-handlers', W3.packet_inputs('fallible-handlers'), {'route_62': 62, 'route_91': 91}),
]


def compile_group(deps, files: dict[str, bytes], roots) -> dict[str, tuple[str, bytes, list[dict]]]:
    depdir, eq_rlib, im_rlib, jem_rlib, evm = deps
    work = ROOT / 'work'
    work.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=work) as name:
        td = Path(name)
        for path, data in files.items():
            (td / path).write_bytes(data)
        shutil.copy(W1.OTHER_RS, td / 'other.rs')
        (td / 'res_mod.rs').write_text(W1.RES_MOD_RS)
        extern = ['--extern', f'eq_lib={eq_rlib}', '--extern', f'indexmap={im_rlib}',
                  '--extern', f'tikv_jemallocator={jem_rlib}']
        for crate in ('inner', 'rates'):
            if crate + '.rs' in files:
                subprocess.run(['rustc', '+1.95.0', '--edition', '2021', '-Copt-level=3', '-Coverflow-checks=yes',
                                '--crate-name', crate, '--crate-type', 'rlib', crate + '.rs'], cwd=td, check=True)
                extern += ['--extern', f'{crate}=lib{crate}.rlib']
        subprocess.run(['rustc', '+1.95.0', *FLAGS, '-L', f'dependency={depdir}', *extern, 'main.rs'],
                       cwd=td, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        objects = [evm.d.Object(p.read_bytes()) for p in sorted(td.glob('*.rcgu.o'))]
    out = {}
    for root in roots:
        tag = f'{len(root)}{root}17h'
        hits = [(o, f) for o in objects for f in o.functions if tag in f[0] and '.text.' + f[0] in o.data]
        if len(hits) != 1:
            raise ValueError(f'{root}: {len(hits)} bodies')
        obj, (sym, section, value, size) = hits[0]
        body = obj.data['.text.' + sym]
        if value != 0 or size != len(body) or obj.sections[section]['name'] != '.text.' + sym:
            raise ValueError(f'{root}: section layout')
        out[root] = (sym, body, [{'offset': off, 'width': 4, 'kind': kind, 'addend': add, 'symbol': rsym}
                                 for off, kind, rsym, add in obj.relocations('.text.' + sym)])
    return out


def callee_name(symbol: str) -> str | None:
    key = W3.symbol_key(symbol)
    for name in ('choose', *CALLEES['timed']):
        if key in (f'_ZN4main{len(name)}{name}', f'_ZN5rates{len(name)}{name}'):
            return name
    return None


def expected_target(copy: str, index: int, rel: dict) -> int:
    name = callee_name(rel['symbol'])
    if name == 'choose':
        return CHOOSE[index]
    if name:
        return CALLEES[copy][name]
    key = W3.symbol_key(rel['symbol'])
    if key == '_ZN4main6check2':
        return W3.PER_COPY[copy][key]
    if key in W3.SHARED:
        return W3.SHARED[key]
    raise ValueError(f'unclassified relocation symbol {key}')


def called_addresses(img, va: int) -> set[int]:
    """Values of every rel32 call or jump field (e8, e9) and GOT call field (ff 15) in one FDE."""
    start, end = img.exact_fde(va)
    code = bytes(img.blob[img.offset(start):img.offset(start) + end - start])
    out = set()
    for i in range(len(code) - 5):
        if code[i] in (0xE8, 0xE9):
            out.add(start + i + 5 + struct.unpack_from('<i', code, i + 1)[0])
        elif code[i] == 0xFF and code[i + 1] == 0x15:
            out.add(start + i + 6 + struct.unpack_from('<i', code, i + 2)[0])
    return out


def verify_wrapper(img, copy: str, group: str, index: int, entry: dict, sym: str, body: bytes,
                   rels: list[dict]) -> dict:
    start, end = img.exact_fde(entry['wrapper'])
    if start != entry['wrapper'] or end - start != entry['size'] or len(body) != entry['size']:
        raise ValueError(f'{copy} {index}: extent {start:#x}..{end:#x}, source {len(body)} bytes')
    target = bytes(img.blob[img.offset(start):img.offset(start) + entry['size']])
    relative = img.relative()
    masked, bound, names = set(), [], set()
    for rel in rels:
        off = rel['offset']
        masked.update(range(off, off + rel['width']))
        got = start + off - rel['addend'] + struct.unpack_from('<i', target, off)[0]
        want = expected_target(copy, index, rel)
        if got != want:
            raise ValueError(f'{copy} {index} +{off:#x}: target {got:#x}, expected {want:#x}')
        name = callee_name(rel['symbol'])
        names.add(name)
        row = {key: rel[key] for key in ('offset', 'width', 'kind', 'addend', 'symbol')} | {'target_va': got}
        if got in relative:
            row['got_target_va'] = relative[got]
        if name in GOT_SLOTS and row.get('got_target_va') != GOT_SLOTS[name]:
            raise ValueError(f'{copy} {index}: GOT slot of {name}')
        bound.append(row)
    if index in HANDLER_CALLEES:
        called = called_addresses(img, entry['handler'])
        for name in HANDLER_CALLEES[index]:
            if name not in names or CALLEES[copy][name] not in called:
                raise ValueError(f'{copy} {index}: {name} is not shared with handler')
    elif CALLEES[copy]['deposit'] != entry['handler']:
        raise ValueError(f'{copy} {index}: deposit is not the listed handler')
    bad = [i for i in range(len(target)) if i not in masked and body[i] != target[i]]
    if bad:
        raise ValueError(f'{copy} {index}: {len(bad)} bytes differ outside relocations, first {bad[:6]}')
    variant = entry['variant']
    return {
        'id': f'node115-fp-action-dispatch-{copy}-wrapper-{index:02d}-{start:x}',
        'label': f'Action dispatch {copy} wrapper [{index}:{variant}] at {start:#x}',
        'copy': copy, 'index': index, 'variant': variant, 'build_group': group, 'symbol': sym,
        'start': start, 'end': end, 'size': len(target),
        'target_body_sha256': hashlib.sha256(target).hexdigest(),
        'source_body_sha256': hashlib.sha256(body).hexdigest(),
        'raw_equal_bytes': sum(a == b for a, b in zip(body, target)),
        'non_reloc_bytes': len(target) - len(masked),
        'relocations': bound,
    }


def build_all(img):
    evm = W3.load_mod('evm_base', W1.EVM_DIR / 'verify.py')
    depdir, eq_rlib, im_rlib = W1.ensure_deps(evm)
    jem_rlib, = depdir.glob('libtikv_jemallocator-*.rlib')
    deps = (depdir, eq_rlib, im_rlib, jem_rlib, evm)
    entries = W2.load_entries()
    blob, records, lines = bytearray(), [], [f'node115 {X.SHA256}', 'flags ' + ' '.join(FLAGS)]
    for copy, shift in COPIES:
        for group, inputs, roots in GROUPS:
            files = inputs(shift)
            files['main.rs'] = edit_return(files['main.rs'].decode()).encode()
            compiled = compile_group(deps, files, roots)
            for root, index in roots.items():
                sym, body, rels = compiled[root]
                rec = verify_wrapper(img, copy, group, index, entries[(copy, index)], sym, body, rels)
                rec |= {'source_offset': len(blob), 'source_length': len(body)}
                blob += body
                records.append(rec)
                name, same, raw = rec['id'], rec['non_reloc_bytes'], rec['raw_equal_bytes']
                lines.append(f'{name} {rec["start"]:#x}..{rec["end"]:#x} {len(body)} B outside-relocations '
                             f'{same}/{same} raw {raw} relocations {len(rels)} ({group}, {root})')
    lines.append('spelling controls (timed copy, tail expression instead of return):')
    for group, inputs, roots in GROUPS:
        for root, (sym, body, rels) in compile_group(deps, inputs(0), roots).items():
            lines.append(f'{group} {root}: ' + W3.difference(img, entries[('timed', roots[root])], body, rels))
    total = sum(r['size'] for r in records)
    raw = sum(r['raw_equal_bytes'] for r in records)
    fields = sum(4 * len(r['relocations']) for r in records)
    lines.append(f'{len(records)} FDEs {total} bytes: {total - fields} bytes outside relocations all equal, '
                 f'{fields} relocation bytes bound to checked targets; {raw} bytes equal before linking')
    doc = {'schema_version': 1, 'target_sha256': X.SHA256, 'flags': FLAGS,
           'rustc': subprocess.check_output(['rustc', '+1.95.0', '--version'], text=True).strip(),
           'rebuilt_sha256': hashlib.sha256(blob).hexdigest(), 'records': records}
    return bytes(blob), doc, lines


verify_report = W3.verify_report


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument('--write', action='store_true')
    args = ap.parse_args()
    blob, doc, lines = build_all(X.load_image())
    out = {'rebuilt.hex': blob.hex() + '\n', 'records.json': json.dumps(doc, indent=1, sort_keys=True) + '\n',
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
