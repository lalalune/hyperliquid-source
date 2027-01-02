#!/usr/bin/env python3
"""MIT. Rebuild existing MIT orderbook sources; statically bind code and unwind."""
import collections
import csv
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
import unwind_compare_115 as u


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def digest(data):
    return hashlib.sha256(data).hexdigest()


def encode(frame):
    return {k: v.hex() if isinstance(v, bytes) else v for k, v in frame.items()}


def main():
    selection = json.loads((HERE / 'selection.json').read_text())
    for path, sha in selection['inputs'].items():
        if not (digest((ROOT / path).read_bytes()) == sha):
            raise AssertionError(('input drift', path))
    raw = (ROOT / u.TARGET).read_bytes()
    if not (digest(raw) == u.SHA256):
        raise AssertionError()
    target = u.Image(raw, u.TARGET_NAMES)
    starts = {int(s, 16) for s in selection['starts']}
    prior = {int(r['start'], 16) for r in csv.DictReader((ROOT / selection['ledger']).open(), delimiter='\t')}
    if not (not starts & prior):
        raise AssertionError('selected address already in frozen bulk ledger')
    registry = json.loads((ROOT / 'research/catalogue/byte-coverage.json').read_text())['windows']
    registered = {w['start']: w for w in registry if w['relocation_qualified']}
    for start in starts:
        if not (start in target.fdes and registered[start]['end'] == target.fdes[start]['end']):
            raise AssertionError()
    by_size = collections.defaultdict(list)
    for start in starts:
        by_size[target.fdes[start]['end'] - start].append(start)
    census = load('orderbook_census', ROOT / selection['census'])
    results = {start: [] for start in starts}
    controls = collections.Counter()
    with tempfile.TemporaryDirectory(prefix='.build-', dir=HERE) as tmp:
        tmp = Path(tmp)
        fde, e1 = tmp / 'fde', tmp / 'e1'
        fde.mkdir(); e1.mkdir()
        census.build(fde)
        # Source-only unit-placement experiment; keep original observations separately.
        placement = tmp / 'placement'
        placement.mkdir()
        subprocess.run(['rustc', '+1.95.0', '--edition=2021', '--crate-name', 'ob_pie',
                        '--crate-type=lib', '-C', 'opt-level=3', '-C', 'overflow-checks=yes',
                        '-C', 'codegen-units=1', '-C', 'relocation-model=pie', '--emit=obj',
                        '--extern', f'ob_stubs={fde / "libob_stubs.rlib"}',
                        '-L', f'dependency={fde}', str(census.HERE / 'lib_pie.rs'),
                        '-o', str(placement / 'ob_pie.o')], check=True, capture_output=True)
        command = ['rustc', '+1.95.0', '--edition=2021', '-C', 'opt-level=3', '-C',
                   'overflow-checks=yes', '-C', 'lto=thin', '-C', 'save-temps', '--crate-name',
                   'stream_e1_thinlto', str(ROOT / selection['rust']), '-o', str(e1 / 'probe')]
        subprocess.run(command, check=True, capture_output=True)
        for path in sorted(tmp.rglob('*.o')):
            blob = path.read_bytes()
            if blob[:4] != b'\x7fELF':
                continue
            obj = u.Object(blob)
            for names, section, offset, size in obj.functions():
                if size not in by_size:
                    continue
                body, fields = obj.body(section, offset, size)
                for start in by_size[size]:
                    if 'placement' in path.parts and start != 0x46deb90:
                        continue
                    original = target.body(start, size)
                    if not u.same_code(body, fields, original):
                        continue
                    frame = obj.frame(section, offset)
                    if not (frame is not None):
                        raise AssertionError()
                    tf = target.frame(start)
                    result = u.cause(frame, tf)
                    # The same comparisons must detect extent and non-relocation corruption.
                    if not (not u.same_code(body[:-1], fields, original)):
                        raise AssertionError()
                    controls['truncated_body_rejected'] += 1
                    masked = {i for at, width in fields for i in range(at, at + width)}
                    for at in (next(i for i in range(size) if i not in masked),
                               next(i for i in reversed(range(size)) if i not in masked)):
                        mutant = bytearray(body); mutant[at] ^= 1
                        if not (not u.same_code(mutant, fields, original)):
                            raise AssertionError()
                        controls['edge_code_mutation_rejected'] += 1
                    # Positive normalization control: only actual object relocation fields.
                    if fields:
                        mutant = bytearray(body); mutant[fields[0][0]] ^= 1
                        if not (u.same_code(mutant, fields, original)):
                            raise AssertionError()
                        controls['relocation_mutation_accepted'] += 1
                    for key in ('range', 'cfa', 'cie', 'personality', 'lsda'):
                        changed = dict(tf)
                        if key == 'range': changed[key] += 1
                        elif key == 'personality': changed[key] = 'wrong_personality'
                        elif tf[key] is None: changed[key] = b'\x01'
                        else: changed[key] = bytes([tf[key][0] ^ 1]) + tf[key][1:] if tf[key] else b'\x01'
                        if not (u.differences(changed, tf)):
                            raise AssertionError(key)
                        controls[key + '_mutation_rejected'] += 1
                    places = list(obj.frame_places())
                    row = dict(fde_index=places.index((section, offset)), fde_count=len(places), symbol=names[0], object=path.relative_to(tmp).as_posix(),
                               object_sha256=digest(blob), code_sha256=digest(body),
                               relocation_fields=fields, raw_difference_offsets=[i for i, (a,b) in enumerate(zip(body, original)) if a != b],
                               result=result, compiled=encode(frame), target=encode(tf))
                    # Duplicate pre/post-LTO objects can provide identical evidence.
                    if not any(r['symbol'] == row['symbol'] and r['compiled'] == row['compiled'] and r['code_sha256'] == row['code_sha256'] for r in results[start]):
                        results[start].append(row)
    # Malformed LSDA encoding and truncation controls; no target instruction is executed.
    for bad in (b'', b'\x00\xff\x01\x00', b'\xff\xff\x01\x04\x00'):
        try: u.parse_lsda(bad, 0, len(bad), lambda *_: 'type')
        except (ValueError, IndexError): controls['malformed_lsda_rejected'] += 1
        else: raise AssertionError('malformed LSDA accepted')
    report = []
    for start in sorted(starts):
        rows = results[start]
        statuses = {r['result'] for r in rows}
        best = 'equal' if 'equal' in statuses else 'padding' if 'padding' in statuses else ','.join(sorted(statuses)) or 'no-code-match'
        report.append(dict(start=hex(start), end=hex(target.fdes[start]['end']), label=registered[start]['label'],
                           status=best, target_code_sha256=digest(target.body(start, target.fdes[start]['end']-start)), candidates=rows))
    print(json.dumps(dict(target_sha256=u.SHA256, rustc=subprocess.check_output(['rustc', '+1.95.0', '--version'], text=True).strip(),
                         controls=dict(controls), statuses=dict(collections.Counter(r['status'] for r in report)), windows=report), indent=2))
    if not (all(r['status'] == 'equal' for r in report)):
        raise AssertionError('missing exact correspondence')
    pair = next(r for r in report if r['start'] == '0x46deb90')
    a = next(c for c in pair['candidates'] if c['result'] == 'padding')
    b = next(c for c in pair['candidates'] if c['object'].startswith('placement/'))
    if not (a['fde_index'] == a['fde_count'] - 1):
        raise AssertionError()
    if not (b['fde_index'] < b['fde_count'] - 1 and b['result'] == 'equal'):
        raise AssertionError()
    if not (a['compiled']['cfa'] == b['compiled']['cfa'] + '00000000'):
        raise AssertionError()


if __name__ == '__main__': main()
