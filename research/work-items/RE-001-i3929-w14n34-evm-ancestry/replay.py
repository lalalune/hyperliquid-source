#!/usr/bin/env python3
"""Narrow i3918 ancestry compatibility replay; no registry writes or target execution."""
from __future__ import annotations
import copy
import hashlib
import importlib.util
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
PACKET = Path(__file__).resolve().parent
ORIGINAL = ROOT / 'research/work-items/RE-011-i3918-evm-remaining-relocations'
sys.path.insert(0, str(ROOT / 'tools'))
import byte_progress as bp
from fde_extents import eh_frame_records


# Later owner corrections: these readers of EvmContract belong to the asset records.
MOVED = {'node115-fp-wst-w1-evm-1808a60': 'assets', 'node115-fp-wst-w1-evm-2f8d3d0': 'assets',
         'node115-fp-wst-w1-evm-47e0110': 'assets'}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def unwrap_original_census_window(window):
    # Inline prior candidates may record only the replaced evidence/source/relocs.
    # Metadata omitted by a layer remains inherited. Explicit older metadata wins.
    current = copy.deepcopy(window)
    while 'prior_candidate' in current:
        prior = current.pop('prior_candidate')
        require(isinstance(prior, dict) and bool(prior),
                'Unsupported or incomplete inline ancestry')
        for field in ('target', 'start', 'end', 'target_body_sha256'):
            require(field not in prior or prior[field] == current[field],
                    'Ancestry changes physical target identity: ' + field)
        current.update(prior)
    return current


def load_rebuild():
    # Private module instance: no global patch of a shared module or pinned file.
    spec = importlib.util.spec_from_file_location('i3918_remaining_w14n34', ORIGINAL / 'rebuild.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.unwrap_original_census_window = unwrap_original_census_window
    load = module._load_sharded_registry

    def load_as_reviewed(*args):
        # The recorded placement selects its windows by the component they had then.
        registry = load(*args)
        for w in registry['windows']:
            if w['id'] in MOVED:
                require(w['component'] in (MOVED[w['id']], 'evm'), 'Moved owner changed again: ' + w['id'])
                w['component'] = 'evm'
        return registry

    module._load_sharded_registry = load_as_reviewed
    return module


def check_focus(registry=None, blob=None):
    mod = load_rebuild()
    sys.path.insert(0, str(ROOT / 'research/work-items/RE-001-node115-four-list-owner-moves'))
    from owner_moves import before  # the owners of the day these records were made
    registry = registry if registry is not None else bp.load_registry(ROOT)
    registry = dict(registry, windows=before(registry['windows']))
    blob = blob if blob is not None else (ROOT / mod.TARGET_REL).read_bytes()
    require(len(blob) == mod.TARGET_SIZE and digest(blob) == mod.TARGET_SHA256,
            'Target node #115 identity changed')
    text = next(s for s in mod.sections(blob) if s['name'] == '.text')
    fdes = {(f['start'], f['end']) for f in eh_frame_records(blob)[1]}
    previous = json.loads((ORIGINAL / 'previous.json').read_text(encoding="utf-8"))['windows']
    focus = json.loads((PACKET / 'focus.json').read_text(encoding="utf-8"))
    expected = {w['id']: w for w in focus['windows']}
    expected.update(previous)
    by_id = {}
    for w in registry['windows']:
        require(w['id'] not in by_id, 'Duplicate live owner id')
        by_id[w['id']] = w
    cache = {}

    def evidence(path):
        if path not in cache:
            p = (ROOT / path).resolve()
            require(p.is_relative_to(ROOT), 'External evidence')
            raw = p.read_bytes()
            require(digest(raw) == registry['evidence_sha256'].get(path),
                    'Evidence digest changed: ' + path)
            cache[path] = raw
        return cache[path]

    def validate_body(w):
        start, end = w['start'], w['end']
        require(w['target'] == 'node115' and (start, end) in fdes, 'Target/FDE extent changed')
        require(text['address'] <= start < end <= text['address'] + text['size'], 'Outside .text')
        offset = text['offset'] + start - text['address']
        captured = blob[offset:offset + end - start]
        require(digest(captured) == w['target_body_sha256'], 'Target body changed')
        source = w['source']
        require(source['encoding'] == 'binary', 'Unexpected source encoding')
        require(source.get('length', end - start) == end - start, 'Source extent changed')
        begin = source.get('offset', 0)
        require(type(begin) is int and begin >= 0, 'Invalid source offset')
        raw = evidence(source['path'])[begin:begin + end - start]
        require(len(raw) == end - start and digest(raw) == source['body_sha256'], 'Source body changed')
        evidence(w['evidence'])
        ref = w.get('relocations')
        rels = []
        if ref:
            record = json.loads(evidence(ref['path']))
            for key in ref['pointer'][:-1]:
                record = record[key]
            if ref['pointer'][0] == 'windows':
                # debug-wave2 uses hexadecimal VAs and body_* field names.
                owner_start, owner_end = int(record['start'], 16), int(record['end'], 16)
                owner_offset, owner_hash = record['body_offset'], record['body_sha256']
            else:
                owner_start, owner_end = record['start'], record['end']
                owner_offset, owner_hash = record['source_offset'], record['source_body_sha256']
            require((owner_start, owner_end, owner_offset, owner_hash) ==
                    (start, end, begin, source['body_sha256']),
                    'Relocation owner changed: ' + w['id'])
            rels = record[ref['pointer'][-1]]
        require(bp.compare(raw, captured, rels)['relocation_qualified'], 'Unmasked byte mismatch')
        masked = {i for r in rels for i in range(r['offset'], r['offset'] + r['width'])}
        flip = next(i for i in range(len(raw)) if i not in masked)
        changed = bytearray(raw)
        changed[flip] ^= 1
        require(not bp.compare(bytes(changed), captured, rels)['relocation_qualified'],
                'Unmasked corruption accepted')
        return captured

    rows = []
    captured_records = []
    md = mod.capstone.Cs(mod.capstone.CS_ARCH_X86, mod.capstone.CS_MODE_64)
    for wid, historical in expected.items():
        require(wid in by_id, 'Missing current owner: ' + wid)
        live = by_id[wid]
        for key in ('id', 'target', 'start', 'end', 'target_body_sha256', 'component'):
            wanted = MOVED.get(wid, historical[key]) if key == 'component' else historical[key]
            require(live[key] == wanted, 'Current ownership/identity changed: ' + key)
        require(not live.get('dependency'), 'First-party ownership changed')
        for other in registry['windows']:
            if other is live or other['target'] != live['target']:
                continue
            require(other['end'] <= live['start'] or live['end'] <= other['start'],
                    'Overlapping current owner')
        prior = unwrap_original_census_window(live)
        require(prior == historical, 'Historical census record changed: ' + wid)
        captured = validate_body(historical)
        validate_body(live)
        if wid not in previous:
            offset = text['offset'] + live['start'] - text['address']
            captured_records.append({'id': wid, 'start_va': hex(live['start']),
                'end_va': hex(live['end']), 'file_offset': hex(offset),
                'target_hex': captured.hex(), 'target_sha256': digest(captured),
                'instructions': [{'va': hex(i.address), 'bytes': i.bytes.hex(),
                    'mnemonic': i.mnemonic, 'operands': i.op_str}
                    for i in md.disasm(captured, live['start'])]})
        rows.append({'id': wid, 'start': live['start'], 'end': live['end'],
                     'target_hex': captured.hex() if wid not in previous else None})
    require(json.loads((PACKET / 'target-records.json').read_text(encoding="utf-8")) ==
            {'target_sha256': mod.TARGET_SHA256, 'records': captured_records},
            'Focused target disassembly changed')
    # Exact focused census records, independent of today's window metadata.
    for entry in focus['census_records']:
        record = json.loads(evidence(entry['path']))
        for key in entry['pointer']:
            record = record[key]
        require(record == entry['record'], 'Focused census fact changed')
    return {'windows_checked': len(rows), 'fde_extents_checked': len(rows),
            'compact_ancestry_windows': len(focus['windows']), 'rows': rows}


def main():
    mod = load_rebuild()
    result = check_focus()
    placed, comparison, previous, _delta = mod.run_placement(ROOT, ROOT / 'research/byte-windows.json')
    require(placed == (ORIGINAL / 'placed.bin').read_bytes(), 'Placed bytes changed')
    for name, value in [('comparison.json', comparison), ('previous.json', previous)]:
        require((json.dumps(value, indent=2) + '\n').encode() == (ORIGINAL / name).read_bytes(),
                'Historical replay changed: ' + name)
    # Invoke the focused regression, including mutation controls and staging.
    import subprocess
    subprocess.run([sys.executable, '-B', 'tools/run_tests.py', 'tests', '--only',
                    'test_evm_i3918_remaining_relocations_115.py'], cwd=ROOT, check=True)
    print(json.dumps({'target_sha256': mod.TARGET_SHA256,
                      'focus': {k: v for k, v in result.items() if k != 'rows'},
                      'historical_summary': comparison['summary']}, indent=2))


if __name__ == '__main__':
    main()
