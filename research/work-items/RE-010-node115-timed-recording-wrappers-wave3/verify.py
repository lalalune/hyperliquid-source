#!/usr/bin/env python3
"""RE-010 #3924: 40 timed and recording action-dispatch entry wrappers (wave 3), node #115.

Rebuilds 20 wrapper shapes per copy with rustc 1.95.0 ThinLTO and no extra LLVM
options, then compares them with the complete #115 FDEs. Sources are the
central-wrapper packets plus the spelling edits listed in this file.

    verify.py           rebuild and compare with the committed files
    verify.py --write   regenerate rebuilt.hex, records.json and offline.log
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import re
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
ITEMS = ROOT / 'research' / 'work-items'
sys.path.insert(0, str(ROOT / 'tools'))
import x86_115 as X  # noqa: E402


def packet(name: str) -> Path:
    return ITEMS / f'RE-010-node115-{name}'


def load_mod(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


W2 = load_mod('wave2_base', packet('timed-recording-wrappers-wave2') / 'verify.py')
W1 = load_mod('wave1_base', packet('timed-recording-account-wrappers-wave1') / 'verify.py')
FLAGS = W2.BASE_FLAGS
COPIES = (('timed', 0), ('recording', 0xB70))

# Shared callees, GOT slots and the one panic Location. Keys are the exact
# symbol text before the 17h hash.
MAP_DROP = ('_ZN99_$LT$alloc..collections..btree..map..BTreeMap$LT$K$C$V$C$A$GT$'
            '$u20$as$u20$core..ops..drop..Drop$GT$4drop')
SHARED = {
    '_ZN4main6check1': 0x5551140,
    '_ZN4main10insert_key': 0x51D26B0,
    '_ZN5alloc11collections9vec_deque21VecDeque$LT$T$C$A$GT$16binary_search_by': 0x57F8FF0,
    '_ZN5alloc11collections5btree3map25IntoIter$LT$K$C$V$C$A$GT$10dying_next': 0x51E4C80,
    '_ZN8indexmap3map25IndexMap$LT$K$C$V$C$S$GT$4hash': 0x4717440,
    '_ZN8indexmap3map4core25IndexMapCore$LT$K$C$V$GT$12get_index_of': 0x3ED25B0,
    MAP_DROP: 0x524D480,
    '_Unwind_Resume': 0x63F0A50,
    'memcmp': 0x64DFB50,
    'panic_bounds_check': 0x64DF620,
    'panic_in_cleanup': 0x64DF4C0,
    'Location': 0x6493B30,
    '_ZN4main7discard': 0x42320D0,
    '_ZN4main5entry': 0x4DC91F0,
    '_ZN4main10or_default': 0x4DA56B0,
}
PER_COPY = {
    'timed': {
        '_ZN4main6check2': 0x5551540,
        '_ZN4main13choose_scalar': 0x50FBA80,
        '_ZN4main12collect_keys': 0x50FA3B0,
        '_ZN4main8schedule': 0x5569580,
        '_ZN4main9authorize': 0x54EDF00,
        '_ZN4main6update': 0x560EB10,
    },
    'recording': {
        '_ZN4main6check2': 0x5551920,
        '_ZN4main13choose_scalar': 0x50F9720,
        '_ZN4main12collect_keys': 0x50FA240,
        '_ZN4main8schedule': 0x5569C10,
        '_ZN4main9authorize': 0x54EDD90,
        '_ZN4main6update': 0x560DD90,
    },
}
# These symbols stand for the handler that entries.tsv lists for the wrapper.
HANDLER_SINKS = ('_ZN4main8sink_ref', '_ZN4main8sink_val', '_ZN4main5apply')
# These wrappers inline the handler body, so no field names the handler.
NO_DIRECT_HANDLER = (18, 65, 73, 76, 77)
# The unwind drop of the key set under construction in liquidate calls another
# instance of the same 139-byte map drop (equal bytes, same dying_next callee).
EXCEPTIONS = {(10, 0x804, MAP_DROP): 0x51B1980}


def once(src: str, old: str, new: str) -> str:
    if src.count(old) != 1:
        raise ValueError(f'expected one occurrence, found {src.count(old)}: {old[:60]}')
    return src.replace(old, new)


def edit_account(src: str) -> str:
    old = '''if let Err(e) = check1($ex, &effective, &aux) {
            return ActionResultWrap::Err(e);
        }'''
    new = '''match check1($ex, &effective, &aux) {
            Ok(()) => {}
            Err(e) => return ActionResultWrap::Err(e),
        }'''
    return once(src, old, new)


def edit_check2(src: str) -> str:
    hits = re.findall(r'check2\(\$ex, effective, keys, [^;]*\)\?;', src)
    if len(hits) != 1:
        raise ValueError(f'check2 spelling: {hits}')
    return once(src, hits[0], 'if let Err(e) = ' + hits[0][:-2] + ' { return Err(e); }')


def edit_both(src: str) -> str:
    src = once(src, 'check1($ex, &effective, &keys)?;',
               'if let Err(e) = check1($ex, &effective, &keys) { return Err(e); }')
    return edit_check2(src)


def edit_user(src: str) -> str:
    # perform_73, perform_76 and perform_77 test for a different account first;
    # perform_76 computes its mode operand inside the call.
    head, tail = src.split('fn perform_73', 1)
    tail, n = re.subn(
        r'if a\.account == \*user \{\s*\*user\s*\} else \{\s*(authorize\(ex, user, &a\.account\)\?)\s*\}',
        r'if a.account != *user { \1 } else { *user }', tail)
    if n != 3:
        raise ValueError(f'account tests: {n}')
    tail = once(tail, '    let mode = u32::from(a.mode[1]) * 3 + 1;\n    update(ex, target, user, mode, true)',
                '    update(ex, target, user, u32::from(a.mode[1]) * 3 + 1, true)')
    return head + 'fn perform_73' + tail


def account_inputs(shift: int) -> dict[str, bytes]:
    return {'main.rs': W1.make_source(shift).encode()}


def packet_inputs(name: str):
    base = load_mod(name.replace('-', '_') + '_base', packet(name) / 'verify.py')

    def inputs(shift: int) -> dict[str, bytes]:
        files = dict(base.inputs())
        src, n = W2.shift_exchange(files['main.rs'].decode(), shift)
        if n != 1:
            raise ValueError(f'{name}: alias_override rewrite {n}')
        files['main.rs'] = src.encode()
        return files
    return inputs


GROUPS = [
    ('account-wrappers', account_inputs, edit_account,
     {'e2b_nop': [0], 'e2b_borrow': [9, 28, 49, 83, 85, 86, 87], 'e2b_dexref': [10, 32, 59]}),
    ('batch-handlers', packet_inputs('batch-handlers'), edit_check2, {'route_2': [2]}),
    ('evm-handlers', packet_inputs('evm-handlers'), edit_both, {'route_18': [18], 'route_65': [65]}),
    ('fallible-handlers', packet_inputs('fallible-handlers'), edit_check2,
     {'route_36': [36], 'route_37': [37], 'route_39': [39]}),
    ('user-abstraction', packet_inputs('user-abstraction'), edit_user,
     {'route_73': [73], 'route_76': [76], 'route_77': [77]}),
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
        if 'inner.rs' in files:
            subprocess.run(['rustc', '+1.95.0', '--edition', '2021', '-Copt-level=3', '-Coverflow-checks=yes',
                            '--crate-name', 'inner', '--crate-type', 'rlib', 'inner.rs'], cwd=td, check=True)
            extern += ['--extern', 'inner=libinner.rlib']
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
        rels = [{'offset': off, 'width': 4, 'kind': kind, 'addend': add, 'symbol': rsym}
                for off, kind, rsym, add in obj.relocations('.text.' + sym)]
        out[root] = (sym, body, rels)
    return out


def symbol_key(symbol: str) -> str:
    name = symbol.removeprefix('.text.')
    if 'anon.' in name:
        return 'Location'
    if name.startswith('_ZN'):
        return name.split('17h', 1)[0]
    for panic in ('panic_bounds_check', 'panic_in_cleanup'):
        if name.startswith('_RNv') and name.endswith(panic):
            return panic
    return name


def expected_target(copy: str, index: int, handler: int, rel: dict) -> int:
    key = symbol_key(rel['symbol'])
    if (index, rel['offset'], key) in EXCEPTIONS:
        return EXCEPTIONS[(index, rel['offset'], key)]
    if key in HANDLER_SINKS:
        return handler
    if key in PER_COPY[copy]:
        return PER_COPY[copy][key]
    if key in SHARED:
        return SHARED[key]
    raise ValueError(f'unclassified relocation symbol {key}')


def verify_wrapper(img, copy: str, group: str, index: int, entry: dict, sym: str, body: bytes,
                   rels: list[dict]) -> dict:
    start, end = img.exact_fde(entry['wrapper'])
    if start != entry['wrapper'] or end - start != entry['size'] or len(body) != entry['size']:
        raise ValueError(f'{copy} {index}: extent {start:#x}..{end:#x}, source {len(body)} bytes')
    target = bytes(img.blob[img.offset(start):img.offset(start) + entry['size']])
    relative = img.relative()
    masked, bound = set(), []
    for rel in rels:
        off = rel['offset']
        masked.update(range(off, off + rel['width']))
        got = start + off - rel['addend'] + struct.unpack_from('<i', target, off)[0]
        want = expected_target(copy, index, entry['handler'], rel)
        if got != want:
            raise ValueError(f'{copy} {index} +{off:#x}: target {got:#x}, expected {want:#x}')
        row = {key: rel[key] for key in ('offset', 'width', 'kind', 'addend', 'symbol')} | {'target_va': got}
        if got in relative:
            row['got_target_va'] = relative[got]
        bound.append(row)
    if entry['handler'] and index not in NO_DIRECT_HANDLER:
        if entry['handler'] not in {r['target_va'] for r in bound}:
            raise ValueError(f'{copy} {index}: handler is not referenced')
    bad = [i for i in range(len(target)) if i not in masked and body[i] != target[i]]
    if bad:
        raise ValueError(f'{copy} {index}: {len(bad)} bytes differ outside relocations, first {bad[:6]}')
    return {
        'id': f'node115-fp-action-dispatch-{copy}-wrapper-{index:02d}-{start:x}',
        'label': f'Action dispatch {copy} wrapper [{index}:{entry["variant"]}] at {start:#x}',
        'copy': copy, 'index': index, 'variant': entry['variant'], 'build_group': group, 'symbol': sym,
        'start': start, 'end': end, 'size': len(target),
        'target_body_sha256': hashlib.sha256(target).hexdigest(),
        'source_body_sha256': hashlib.sha256(body).hexdigest(),
        'raw_equal_bytes': sum(a == b for a, b in zip(body, target)),
        'non_reloc_bytes': len(target) - len(masked),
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
    evm = load_mod('evm_base', W1.EVM_DIR / 'verify.py')
    depdir, eq_rlib, im_rlib = W1.ensure_deps(evm)
    jem_rlib, = depdir.glob('libtikv_jemallocator-*.rlib')
    deps = (depdir, eq_rlib, im_rlib, jem_rlib, evm)
    entries = W2.load_entries()
    blob, records, lines = bytearray(), [], [f'node115 {X.SHA256}', 'flags ' + ' '.join(FLAGS)]
    for copy, shift in COPIES:
        for group, inputs, edit, roots in GROUPS:
            files = inputs(shift)
            files['main.rs'] = edit(files['main.rs'].decode()).encode()
            compiled = compile_group(deps, files, roots)
            for root, indexes in roots.items():
                sym, body, rels = compiled[root]
                offset = len(blob)
                blob += body
                for index in indexes:
                    rec = verify_wrapper(img, copy, group, index, entries[(copy, index)], sym, body, rels)
                    rec |= {'source_offset': offset, 'source_length': len(body)}
                    records.append(rec)
                    lines.append(f'{rec["id"]} {rec["start"]:#x}..{rec["end"]:#x} {rec["size"]} B '
                                 f'outside-relocations {rec["non_reloc_bytes"]}/{rec["non_reloc_bytes"]} '
                                 f'raw {rec["raw_equal_bytes"]} relocations {len(rec["relocations"])} ({group}, {root})')
    lines.append('spelling controls (timed copy, source without the edits in this packet):')
    for group, inputs, edit, roots in GROUPS:
        for root, (sym, body, rels) in compile_group(deps, inputs(0), roots).items():
            lines.append(f'{group} {root}: ' + difference(img, entries[('timed', roots[root][0])], body, rels))
    total = sum(r['size'] for r in records)
    raw = sum(r['raw_equal_bytes'] for r in records)
    fields = sum(4 * len(r['relocations']) for r in records)
    lines.append(f'{len(records)} FDEs {total} bytes: {total - fields} bytes outside relocations all equal, '
                 f'{fields} relocation bytes bound to checked targets; {raw} bytes equal before linking')
    doc = {'schema_version': 1, 'target_sha256': X.SHA256, 'flags': FLAGS,
           'rustc': subprocess.check_output(['rustc', '+1.95.0', '--version'], text=True).strip(),
           'rebuilt_sha256': hashlib.sha256(blob).hexdigest(), 'records': records}
    return bytes(blob), doc, lines


def verify_report(archived: bytes, fresh: dict) -> dict[str, str]:
    """Keep this packet's one-space JSON exact before checking the two-space Wave 1 format."""
    reference = json.loads(archived)
    if (json.dumps(reference, indent=1) + '\n').encode() != archived:
        raise ValueError('noncanonical records.json')
    return W1.verify_report((json.dumps(reference, indent=2) + '\n').encode(), fresh)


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
