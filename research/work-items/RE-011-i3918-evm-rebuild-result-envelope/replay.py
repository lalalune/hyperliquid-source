#!/usr/bin/env python3
"""Offline static target interpretation + independently compiled Rust comparison."""
import csv
import hashlib
import json
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[3]
PACKET = Path(__file__).resolve().parent
WORK = ROOT / 'work/worker34/result-envelope'
WORK.mkdir(parents=True, exist_ok=True)

def run(args, **kwargs):
    return subprocess.run(args, cwd=ROOT, check=True, text=True, capture_output=True, **kwargs)

# The existing interpreter authenticates the full ELF, decodes actual FDE bodies,
# jump table, branches and helper call arguments; it does not execute the capture.
run([sys.executable, 'tools/evm_call_outcome_codec_115.py', '--out', str(WORK / 'oracle')])
rows = list(csv.DictReader((WORK / 'oracle/serializer-cases.tsv').open(), delimiter='\t'))
assert len(rows) == 2112
stdin = ''.join('\t'.join(r.values()) + '\n' for r in rows)
columns = ['appended_hex', 'grow_calls', 'final_length', 'result_words', 'writer_calls']
expected = ['\t'.join(r[c] for c in columns) for r in rows]
source = ROOT / 'src/node115-read-precompile-result/src/lib.rs'
envelope = source.with_name('envelope.rs')

def compare(label, replacement=None):
    d = WORK / label
    d.mkdir(exist_ok=True)
    lib = source
    if replacement:
        (d / 'lib.rs').write_text(source.read_text(encoding="utf-8"), encoding="utf-8")
        old, new = replacement
        body = envelope.read_text(encoding="utf-8")
        assert body.count(old) == 1, old
        (d / 'envelope.rs').write_text(body.replace(old, new), encoding="utf-8")
        lib = d / 'lib.rs'
    rlib = d / 'libnode115_read_precompile_result.rlib'
    run(['rustc', '--edition=2021', '--crate-type=rlib', '--crate-name=node115_read_precompile_result', '-C', 'opt-level=3', str(lib), '-o', str(rlib)])
    probe = d / 'probe'
    run(['rustc', '--edition=2021', '-C', 'opt-level=3', str(PACKET / 'probe.rs'), '--extern', f'node115_read_precompile_result={rlib}', '-o', str(probe)])
    got = run([str(probe)], input=stdin).stdout.splitlines()
    assert len(got) == len(expected)
    bad = [i for i,(a,b) in enumerate(zip(got,expected)) if a != b]
    if not replacement:
        assert not bad, [(rows[i], got[i]) for i in bad[:2]]
    else:
        assert bad, label
    return {'mismatched_cases': len(bad), 'rlib_sha256': hashlib.sha256(rlib.read_bytes()).hexdigest()}

results = {name: compare(name) for name in ['build-a', 'build-b']}
assert results['build-a']['rlib_sha256'] == results['build-b']['rlib_sha256']
mutations = {
    'inverted-struct-header': ('if struct_as_map { 0x82 } else { 0x92 }', 'if struct_as_map { 0x92 } else { 0x82 }'),
    'reserve-on-equality': ('writer.remaining() < bytes.len()', 'writer.remaining() <= bytes.len()'),
    'wrong-gas-error-tag': ('[0x8000_0000_0000_0000, code, payload]', '[0x8000_0000_0000_0001, code, payload]'),
    'swapped-unit-name': ('ReadPrecompileResult::OutOfGas => b"OutOfGas"', 'ReadPrecompileResult::OutOfGas => b"Error"'),
}
results.update({name: compare(name, mutation) for name, mutation in mutations.items()})
report = {
    'target_sha256': 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301',
    'compiler': run(['rustc', '--version']).stdout.strip(),
    'cases': len(rows), 'compared_fields': columns,
    'target_body': {'start': '0x5af5570', 'end': '0x5af5af6', 'length': 1414, 'sha256': 'c66ec0c2c3c305171e4469451a269d93be048289695d0fc246f219992bf64f31'},
    'target_case_sha256': hashlib.sha256((WORK / 'oracle/serializer-cases.tsv').read_bytes()).hexdigest(),
    'sources': {str(p.relative_to(ROOT)): hashlib.sha256(p.read_bytes()).hexdigest() for p in [source, envelope, PACKET / 'probe.rs']},
    'results': results,
    'limits': 'Helper-stubbed static comparison; no target execution, raw-byte identity, native ABI or helper closure claim.'
}
(WORK / 'report.json').write_text(json.dumps(report, indent=2) + '\n', encoding="utf-8")
print(json.dumps(report, indent=2))
