"""Static check of the #115 root timestamp visitor, full FDE and twelve field descriptors."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
BASE = HERE.parent / 'RE-009-node115-abci-low-root-writers'
spec = importlib.util.spec_from_file_location('leaf', BASE / 'verify.py')
leaf = importlib.util.module_from_spec(spec)
spec.loader.exec_module(leaf)
require = leaf.require
START = 0x141b1e0
SIZE = 451
SOURCE_SIZE = SIZE
PRIOR = HERE.parent / 'RE-009-node115-abci-low-root-timestamp'
prior_spec = importlib.util.spec_from_file_location('suffix', PRIOR / 'verify.py')
suffix = importlib.util.module_from_spec(prior_spec)
prior_spec.loader.exec_module(suffix)
path = suffix.path
import unwind_compare_115 as unwind


def _strict_object_pairs_224_0234(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def frame(image, va):
    row = image.frame(va)
    require(row and row['range'] == SIZE, 'missing complete unwind record')
    return row


def frame_record(row):
    return {k: row[k].hex() if isinstance(row[k], bytes) else row[k] for k in unwind.FIELDS}


def verify_frame(first, va):
    original = frame(unwind.load_target(), START)
    compiled = frame(unwind.Image(first), va)
    changed = unwind.differences(compiled, original)
    require(not changed, 'unwind mismatch')
    require(original['personality'] == 'rust_eh_personality' and
            len(original['cie']) == len(original['cfa']) == 32 and len(original['lsda']) == 53,
            'unexpected unwind layout')
    for field in ('cie', 'cfa', 'lsda'):
        control = compiled.copy()
        raw = control[field]
        control[field] = bytes([raw[0] ^ 1]) + raw[1:]
        require(unwind.differences(control, original) == [field], 'failed unwind control')
    print('rejected three unwind controls')
    print('unwind comparison', changed, 'CFA', len(original['cfa']), len(compiled['cfa']),
          'CIE', len(original['cie']), len(compiled['cie']),
          'LSDA', len(original['lsda'] or b''), len(compiled['lsda'] or b''))
    return dict(target=frame_record(original), compiled=frame_record(compiled), differences=changed)


def build(where):
    cmd = ['cargo', '+1.95.0', 'rustc', '--release', '--offline', '--locked',
           '--bin', 'root-timestamp', '--', '-Clink-arg=-Wl,--emit-relocs,--no-relax']
    print(' '.join(cmd), flush=True)
    env = dict(os.environ, CARGO_HOME=str(where / 'home'), CARGO_TARGET_DIR=str(where / 'target'))
    subprocess.run(cmd, check=True, cwd=HERE, env=env)
    return (where / 'target/release/root-timestamp').read_bytes()


def analyze(src, node):
    va, = [a for a, (name, n) in src.functions.items() if '14root_timestamp9timestamp' in name and n == SOURCE_SIZE]
    function_va = va
    start = START
    size = SIZE
    data = src.read(va, size)
    native = node.read(start, size)
    result = leaf.compare(src, node, va, start, size, data, native)
    count = leaf.controls(src, node, va, start, data, native)
    require(result['unmasked'] == 391 and len(result['relocations']) == 15, 'field count')
    fields = tuple((r['offset'], r['width']) for r in result['relocations'])
    mask = {i for pos, width in fields for i in range(pos, pos + width)}
    require(min(mask) >= 31 and len(mask) == 60, 'entry bytes must all match')
    for i in range(size):
        if i not in mask:
            broken = data[:i] + bytes([data[i] ^ 1]) + data[i + 1:]
            require(not unwind.same_code(broken, fields, native), 'missed fixed-byte change')
    print('rejected 391 fixed-byte changes including all 31 entry bytes')
    # Resolve the shared buffered fallback independently in this ELF.
    fallback = result['relocations'][0]
    require(fallback['target_destination'] == leaf.COLD, 'cold edge')
    cold = fallback['compiled_destination']
    require(src.functions[cold][1] == 432, 'cold extent')
    proof = leaf.compare(src, node, cold, leaf.COLD, 432, src.read(cold, 432), node.read(leaf.COLD, 432))
    row = dict(start=start, end=START+SIZE, target_fde=node.fdes[START, START+SIZE],
               target_function_start=START, source_function_start=function_va,
               source_function_size=SOURCE_SIZE, target_function_size=SIZE,
               target_body_sha256=leaf.sha(native), source_va=va, source_fde=src.fdes[function_va, function_va+SOURCE_SIZE],
               source_offset=0, source_body_sha256=leaf.sha(data), symbol=src.functions[function_va][0],
               controls_rejected=count, path=path(node), **result)
    print(f'{start:#x} length={size} raw_equal={size-len(result["raw_difference_offsets"])} '
          f'unmasked=391/391 fields_bound=15 rejected={count} fallback_fields={len(proof["relocations"])}')
    return dict(target_sha256=leaf.SHA, records=[row], supporting_fallback=proof), data


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    target = leaf.TARGET.read_bytes()
    require(leaf.sha(target) == leaf.SHA, 'wrong #115 image')
    print(HERE.name, leaf.SHA, flush=True)
    node = leaf.Image(target, target=True)
    (ROOT / 'work').mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / 'work') as tmp:
        first, second = [build(Path(tmp) / s) for s in ('one', 'two')]
        print('two build hashes', leaf.sha(first), leaf.sha(second))
        require(first == second, 'two builds differ')
        result, body = analyze(leaf.Image(first), node)
    result['unwind'] = verify_frame(first, result['records'][0]['source_va'])
    if not args.write:
        old = json.loads((HERE / 'records.json').read_bytes(), object_pairs_hook=_strict_object_pairs_224_0234)
        require(old['unwind'] == json.loads(json.dumps(result['unwind'])), 'changed unwind')
    leaf.replay(HERE, result, body, node, args.write)


if __name__ == '__main__':
    main()
