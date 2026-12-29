#!/usr/bin/env python3
"""MIT: offline whole-function binding for the selected slab/levels family."""
import collections
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
import unwind_compare_115 as u
BASE = ROOT / 'research/work-items/RE-006-node115-orderbook-serde-types'

def sha(b): return hashlib.sha256(b).hexdigest()
def enc(frame): return {k: v.hex() if isinstance(v, bytes) else v for k, v in frame.items()}

def main():
    for rel, digest in json.loads((HERE / 'inputs.json').read_text(encoding="utf-8")).items():
        assert sha((ROOT / rel).read_bytes()) == digest, ('input drift', rel)
    selection = json.loads((HERE / 'selection.json').read_text(encoding="utf-8"))
    records = json.loads((HERE / 'focused-records.json').read_text(encoding="utf-8"))
    starts = {r['start'] for r in records}
    assert starts == {int(s, 16) for s in selection['open_row']['starts'].split()}
    assert not starts & {int(s, 16) for s in selection['prior_worker_starts']}
    raw = (ROOT / u.TARGET).read_bytes()
    assert sha(raw) == selection['target_sha256'] == u.SHA256
    target = u.Image(raw, u.TARGET_NAMES)
    spec = importlib.util.spec_from_file_location('serde_verify', BASE / 'verify.py')
    v = importlib.util.module_from_spec(spec); spec.loader.exec_module(v)
    vt = v.Target()
    controls = collections.Counter()
    candidates = collections.defaultdict(list)
    with tempfile.TemporaryDirectory(prefix='.replay-', dir=HERE) as temp:
        temp = Path(temp)
        env = dict(os.environ, CARGO_HOME=str(temp/'home'), CARGO_TARGET_DIR=str(temp/'out'),
                   CARGO_BUILD_JOBS='2', RUSTFLAGS='-C save-temps')
        command = ['cargo', '+1.95.0', 'build', '--release', '--offline', '--locked',
                   '--manifest-path', str(BASE/'harness/Cargo.toml')]
        result = subprocess.run(command, cwd=ROOT, env=env, capture_output=True, text=True)
        if result.returncode: raise RuntimeError(result.stderr)
        objects = sorted((temp/'out/release/deps').glob('orderbook_serde_types-*.rcgu.o'))
        objects = [p for p in objects if p.read_bytes()[:4] == b'\x7fELF' and not p.name.endswith('.rcgu.o.rcgu.o')]
        built = {}
        for p in objects:
            for name, body, rels in v.functions(p): built.setdefault(name, (body, rels))
        for p in objects:
            blob = p.read_bytes(); obj = u.Object(blob)
            for names, section, offset, size in obj.functions():
                body, fields = obj.body(section, offset, size)
                for rec in records:
                    start = rec['start']
                    assert target.fdes[start]['end'] == rec['end']
                    if size != rec['end'] - start: continue
                    original = target.body(start, size)
                    if not u.same_code(body, fields, original): continue
                    assert sha(body) == rec['source_body_sha256'], ('compiled body drift', hex(start))
                    name = names[0]
                    operands = v.resolve(vt, start, *built[name], built)
                    compiled, expected = obj.frame(section, offset), target.frame(start)
                    assert compiled is not None
                    status = u.cause(compiled, expected)
                    assert status == 'equal', (hex(start), status)
                    assert expected['lsda'] is None and compiled['lsda'] is None
                    assert not u.same_code(body[:-1], fields, original)
                    assert not u.same_code(body + b'\0', fields, original)
                    controls['wrong_extent_rejected'] += 2
                    masked = {i for at, width in fields for i in range(at, at+width)}
                    edges = [next(i for i in range(size) if i not in masked), next(i for i in reversed(range(size)) if i not in masked)]
                    for at in edges:
                        bad = bytearray(body); bad[at] ^= 1
                        assert not u.same_code(bad, fields, original)
                        controls['edge_mutation_rejected'] += 1
                    if fields:
                        bad = bytearray(body); bad[fields[0][0]] ^= 1
                        assert u.same_code(bad, fields, original)
                        controls['relocation_mutation_accepted'] += 1
                    for key in u.FIELDS:
                        bad = dict(expected)
                        if key == 'range': bad[key] += 1
                        elif key == 'types': bad[key] = ('wrong_type',)
                        elif key == 'personality': bad[key] = 'wrong_personality'
                        elif expected[key] is None: bad[key] = b'\1'
                        else: bad[key] = expected[key] + b'\1'
                        assert u.differences(bad, expected), key
                        controls[key+'_mutation_rejected'] += 1
                    places = list(obj.frame_places())
                    candidates[start].append(dict(symbol=name, object=p.name, object_sha256=sha(blob),
                        source_body_sha256=sha(body), relocation_fields=fields, operands=operands,
                        raw_difference_offsets=[i for i, (a,b) in enumerate(zip(body,original)) if a!=b],
                        fde_index=places.index((section,offset)), fde_count=len(places),
                        status=status, compiled=enc(compiled), target=enc(expected)))
        # Structurally malformed LSDA controls remain relevant to absence claims.
        for bad in (b'', b'\x00\xff\x01\x00', b'\xff\xff\x01\x04\x00'):
            try: u.parse_lsda(bad, 0, len(bad), lambda *_: 'type')
            except (ValueError, IndexError): controls['malformed_lsda_rejected'] += 1
            else: raise AssertionError('malformed LSDA accepted')
    rows = []
    for rec in records:
        start = rec['start']; assert candidates[start], hex(start)
        rows.append(dict(start=hex(start), end=hex(rec['end']), label=rec['label'],
            target_code_sha256=sha(target.body(start,rec['end']-start)), candidates=candidates[start]))
    report = dict(target_sha256=u.SHA256, rustc=subprocess.check_output(['rustc','+1.95.0','--version'],text=True).strip(),
        windows=rows, controls=dict(controls), complete_functions=len(rows),
        exact_unwind=len(rows), absent_lsda=len(rows), captured_execution=False)
    print(json.dumps(report, separators=(',',':')))

if __name__ == '__main__': main()
