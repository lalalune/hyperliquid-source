#!/usr/bin/env python3
"""RE-010 #3924: ten more timed and recording action entry wrappers (wave 5), node #115.

Actions 3, 4, 43, 52 and 66. Builds the central-wrapper sources with the
changes below and sources.rs, and compares complete FDEs.

    verify.py           rebuild and compare with the committed files
    verify.py --write   regenerate rebuilt.hex, records.json and offline.log
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import struct
import subprocess
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
ITEMS = ROOT / 'research' / 'work-items'


def load_mod(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


W4 = load_mod('wave4_base', ITEMS / 'RE-010-node115-timed-recording-wrappers-wave4' / 'verify.py')
W3, X, W1, W2, FLAGS = W4.W3, W4.X, W4.W1, W4.W2, W4.FLAGS
COPIES = W3.COPIES
once = W4.once
EXTRA = (HERE / 'sources.rs').read_text()


def section(name: str) -> str:
    """One marked section of sources.rs."""
    head = f'// ---- {name}\n'
    start = EXTRA.index(head) + len(head)
    end = EXTRA.find('// ---- ', start)
    return EXTRA[start:end if end >= 0 else len(EXTRA)]


def edit_batch(src: str) -> str:
    """cancel and cancel_by_cloid: the handler is called, the key selection is a
    block with its own iterator, and the macro returns the handler result."""
    src = W4.edit_return(src)
    start = src.index('macro_rules! handler {')
    end = src.index('\n}\n', start) + 3
    batch = src[start:end].replace('macro_rules! handler {', 'macro_rules! batch {')
    batch = once(batch, '            let keys = $select?;\n', section('batch keys'))
    src = src[:end] + batch + src[end:]
    for index, row in ((3, 'Cancel'), (4, 'Cloid')):
        src = once(src, f'handler!(route_{index}(ex,user,act:Cancels<{row}>) true, select(&act.0,ex),invoke(act,*user,ex));',
                   f'batch!(route_{index}(ex,user,act:Cancels<{row}>) true, select(&act.0,ex),'
                   f'sink_val::<{index}, _>(act,*user,ex));')
    return once(src, 'fn main() {', section('batch sink') + 'fn main() {')


def edit_multi(src: str) -> str:
    """multi_sig: keys come from the outer object, and the timed router is called
    with the inner action and its index."""
    src = W4.edit_return(src)
    src = once(src, '''handler!(route_52(ex, user, act: Multi) classify(&act.inner),
    choose::<52, _>(&*act.inner, ex), sink_ref::<52, _>(act, user, ex));
''', section('multi_sig'))
    return once(src, 'fn main() {', 'fn main() {\n    black_box(router as *const ());')


def edit_account(src: str) -> str:
    """vault_modify and reserve_request_weight: callees that do not capture the
    state, and an explicit return at the end of reserve_request_weight."""
    src = W3.edit_account(src)
    src = once(src, 'black_box((ex, user, &mut payload));',
               'ex.mode = ex.mode.wrapping_add(payload[0]);\n    black_box((user as *const _ as usize, &mut payload));')
    src = once(src, 'black_box((ex, u, fee, rest));',
               'ex.mode = ex.mode.wrapping_add(fee as u8);\n'
               '    black_box((u as *const _ as usize, fee, rest as *const _ as usize));')
    tail = '''    if let Err(e) = reserve(ex, &u, act.0, &act.1) {
        return ActionResultWrap::Err(e);
    }
    ActionResultWrap::OkUnit'''
    return once(src, tail, tail.replace('    ActionResultWrap::OkUnit', '    return ActionResultWrap::OkUnit;'))


GROUPS = [
    ('batch-handlers', W3.packet_inputs('batch-handlers'), edit_batch, {'route_3': 3, 'route_4': 4}),
    ('fallible-handlers', W3.packet_inputs('fallible-handlers'), edit_multi, {'route_52': 52}),
    ('account-wrappers', W3.account_inputs, edit_account, {'e2b_vault': 43, 'e2b_reserve': 66}),
]

# Calls into the handler that RE-010-node115-action-entry-inventory lists.
TO_HANDLER = ('_ZN4main8sink_val', '_ZN4main5vault', '_ZN4main6router')
# reserve_request_weight calls the callee that its listed handler also calls.
VIA_HANDLER = ('_ZN4main7reserve',)
# The classify GOT slot, as bound in RE-010-node115-fallible-handlers.
CLASSIFY = ('_ZN5inner8classify', 0x64E7A78, 0x36C30F0)
# The key-selection callee of multi_sig has no second source here; the
# addresses are read from the two wrappers.
CHOOSE = {'timed': 0x4E10080, 'recording': 0x4E0FD10}
# Each row type has its own key collector (central 0x27852b0 and 0x2785a10 in
# RE-010-node115-batch-handlers). These addresses are read from the wrappers.
COLLECT = {('timed', 3): 0x50FB610, ('timed', 4): 0x50FAE20,
           ('recording', 3): 0x50F9480, ('recording', 4): 0x50FB250}


def expected_target(copy: str, index: int, entry: dict, rel: dict) -> int:
    key = W3.symbol_key(rel['symbol'])
    if key == '_ZN4main12collect_keys' and (copy, index) in COLLECT:
        return COLLECT[(copy, index)]
    if key in TO_HANDLER:
        return entry['handler']
    if key == CLASSIFY[0]:
        return CLASSIFY[1]
    if key == '_ZN4main6choose':
        return CHOOSE[copy]
    if key in W3.PER_COPY[copy]:
        return W3.PER_COPY[copy][key]
    if key in W3.SHARED:
        return W3.SHARED[key]
    if key in VIA_HANDLER:
        return -1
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
        want = expected_target(copy, index, entry, rel)
        if want == -1:
            if got not in W4.called_addresses(img, entry['handler']):
                raise ValueError(f'{copy} {index} +{off:#x}: {got:#x} is not called by the handler')
        elif got != want:
            raise ValueError(f'{copy} {index} +{off:#x}: target {got:#x}, expected {want:#x}')
        row = {key: rel[key] for key in ('offset', 'width', 'kind', 'addend', 'symbol')} | {'target_va': got}
        if got in relative:
            row['got_target_va'] = relative[got]
        if got == CLASSIFY[1] and row.get('got_target_va') != CLASSIFY[2]:
            raise ValueError(f'{copy} {index}: classify GOT slot')
        bound.append(row)
    if entry['handler'] not in {r['target_va'] for r in bound} and index != 66:
        raise ValueError(f'{copy} {index}: handler is not referenced')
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
        for group, inputs, edit, roots in GROUPS:
            files = inputs(shift)
            files['main.rs'] = edit(files['main.rs'].decode()).encode()
            compiled = W4.compile_group(deps, files, roots)
            for root, index in roots.items():
                sym, body, rels = compiled[root]
                rec = verify_wrapper(img, copy, group, index, entries[(copy, index)], sym, body, rels)
                rec |= {'source_offset': len(blob), 'source_length': len(body)}
                blob += body
                records.append(rec)
                name, same, raw = rec['id'], rec['non_reloc_bytes'], rec['raw_equal_bytes']
                lines.append(f'{name} {rec["start"]:#x}..{rec["end"]:#x} {len(body)} B outside-relocations '
                             f'{same}/{same} raw {raw} relocations {len(rels)} ({group}, {root})')
    lines.append('controls (timed copy, central-wrapper source without the changes in this packet):')
    for group, inputs, edit, roots in GROUPS:
        for root, (sym, body, rels) in W4.compile_group(deps, inputs(0), roots).items():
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
