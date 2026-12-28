"""Compare two direct callees of the node #115 finalized-withdrawal tracker."""
import argparse
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
ENTRIES = HERE.parent / 'RE-010-i3917-bridge-deposit-entries'
sys.path.insert(0, str(ENTRIES))
import check
import verify
from verify import calls, digest, require, v

TRACKER = 0x368c5b0
COUNTER = 0x4351f60
KEYS = 0x3dbacc0
STEPS = {0x37c5300, 0x37c8780}
COUNT_PATH = {COUNTER: (TRACKER, 0x368cc57, 0x43523ce,
                        [0x37c5300, 0x37c8780, 0x35bd570, 0x4552770, 0x4552770, 0x37c8780, 0x35bd570])}
KEY_PATH = {KEYS: (TRACKER, 0x368d28b, 0x37c5300, 104)}


def build(directory):
    # Start with the tested, locked tally probe. Only the scratch copy changes.
    check.build(directory)
    probe = directory / 'probe'
    main = probe / 'src/main.rs'
    marker = 'fn main() {'
    source = main.read_text(encoding="utf-8")
    require(source.count(marker) == 1, 'main anchor')
    main.write_text(source.replace(marker, (HERE/'finalized.rs').read_text(encoding="utf-8") +
                                   '\nfn main() {\n    black_box(a368c5b0 as *const ());'), encoding="utf-8")
    args = ['-j3', '--offline', '--locked', '--manifest-path', str(probe/'Cargo.toml'),
            '--target-dir', str(directory/'target')]
    subprocess.run(['cargo', '+1.95.0', 'test', *args, 'finalized_tests'], check=True)
    for inline in [True, False]:
        if not inline:
            path = probe / 'base/src/lib.rs'
            lib = path.read_text(encoding="utf-8")
            hint = '    #[inline]\n    fn next('
            require(lib.count(hint) == 1, 'iterator anchor')
            path.write_text(lib.replace(hint, '    fn next('), encoding="utf-8")
        subprocess.run(['cargo', '+1.95.0', 'rustc', '--release', *args, '--',
                        '-C', 'link-arg=-Wl,--emit-relocs'], check=True)
        yield (directory/'target/release/signature_pair_probe').read_bytes()


def sizes(data):
    sc = v.sections(data)
    syms = v.symbols(data, sc)
    start, = [a for a, (name, _) in syms.items() if name == 'a368c5b0']
    size = syms[start][1]
    edges = calls(v.read(data, sc, start, size), start)
    count, = [syms[a][1] for a in edges.values() if syms.get(a, ('',))[0] == '_ZN4base6SatSum7sat_sum']
    keys, = [syms[a][1] for a in edges.values() if 'SpecFromIter' in syms.get(a, ('',))[0]]
    return [size, count, keys]


def unwind(blob, frames, address, size, node):
    """Validate pointer encodings before comparing the remaining unwind bytes."""
    sc = v.sections(blob)
    item, = [row for row in frames if row['start'] == address]
    f, c, lsda = (item[k] for k in ('fde', 'cie', 'lsda'))
    require(item['end'] == address+size, 'unwind extent')
    frame = v.read(blob, sc, f, 4+int.from_bytes(v.read(blob, sc, f, 4), 'little'))
    common = v.read(blob, sc, c, 4+int.from_bytes(v.read(blob, sc, c, 4), 'little'))
    require(struct.unpack_from('<IiI', frame, 4) == (f+4-c, address-f-8, size), 'FDE links')
    out = dict(item, frame=frame.hex(), common=common.hex())
    if lsda is None:
        require(len(common) == 24 and common[8:12] == b'\x01zR\x00' and common[16] == 0x1b
                and frame[16] == 0, 'zR')
    else:
        require(len(common) == 32 and common[8:14] == b'\x01zPLR\x00' and common[17:19] == b'\x07\x9b'
                and common[23:25] == b'\x1b\x1b' and frame[16] == 4
                and f+17+struct.unpack_from('<i', frame, 17)[0] == lsda, 'zPLR')
        slot = c+19+struct.unpack_from('<i', common, 19)[0]
        personality = int(v.dynamic(blob, sc)[slot], 16)
        if node:
            require((slot, personality) == (0x64efa28, 0x5cad7b0)
                    and any(r['start'] == personality for r in frames), 'node personality')
        else:
            require(v.symbols(blob, sc)[personality][0] == 'rust_eh_personality', 'probe personality')
        end = min(r['lsda'] for r in frames if r.get('lsda') and r['lsda'] > lsda)
        require(end-lsda == 24, 'exception span')
        out.update(slot=slot, personality=personality, exception=v.read(blob, sc, lsda, 24).hex())
    return out


def compare_frames(left, right):
    require(bool(left['lsda']) == bool(right['lsda']), 'exception presence')
    for key in ['frame', 'common', 'exception']:
        a, b = (bytes.fromhex(r.get(key, '')) for r in (left, right))
        skip = {'frame': set(range(4, 12)), 'common': set(), 'exception': set()}[key]
        if left['lsda'] and key in ('frame', 'common'):
            i = 17 if key == 'frame' else 19
            skip.update(range(i, i+4))
        require(len(a) == len(b) and all(x == y or i in skip for i, (x, y) in enumerate(zip(a, b))), key)


def check_frames(node, default, outlined, doc):
    frames = [v.eh_frame_records(blob, v.sections(blob))[1] for blob in (node, default, outlined)]
    for row in doc['functions'].values():
        addr = row['start']
        size = row['end']-addr
        use_keys = addr == KEYS
        left = unwind(node, frames[0], addr, size, True)
        right = unwind(outlined if use_keys else default, frames[2 if use_keys else 1],
                       row['probe'] if use_keys else row['probe_start'], size, False)
        require(bool(left['lsda']) == use_keys, 'unexpected LSDA')
        compare_frames(left, right)
        for key, pos in [('frame', 24), ('common', 14)] + ([('exception', 5)] if use_keys else []):
            changed = bytearray.fromhex(right[key])
            changed[pos] ^= 1
            verify.reject(compare_frames, left, dict(right, **{key: changed.hex()}))
        row.update(node_unwind=left, probe_unwind=right)
        print(hex(addr), 'FDE, CIE, exception span', *[len(left.get(k, ''))//2
                                                       for k in ['frame', 'common', 'exception']])


def compare(directory, node, bounds):
    require(bounds[TRACKER] == 0x368d379, 'caller FDE')
    sec = v.sections(node)
    default, outlined = build(directory)
    controls = [sizes(default), sizes(outlined)]
    print('Tracker, count and keys, default and without iterator hint', controls)
    require(controls == [[3528, 1134, 806], [3528, 1472, 834]], 'extent controls')
    # Reuse the existing RELA and corruption checks with this specialization's call paths.
    with patch.dict(verify.COUNTS, COUNT_PATH, clear=True), patch.object(verify, 'STEPS', STEPS):
        bodies, doc = verify.examine(default, node, bounds)
    with patch.dict(check.COLLECT, KEY_PATH, clear=True):
        extra, key_doc = check.examine(outlined, node, bounds, keys=True)
    row = key_doc['functions'][hex(KEYS)]
    row.update(offset=len(bodies), inline_hint=False)
    doc['functions'][hex(KEYS)] = row
    twin = json.loads((ENTRIES/'records.json').read_bytes())['functions']['0x3dbb6b0']
    require(bounds[twin['start']] == twin['end'] and twin['end']-twin['start'] == len(extra), 'twin extent')
    left = v.read(node, sec, twin['start'], len(extra))
    right = v.read(node, sec, KEYS, len(extra))
    require(digest(left) == twin['target_sha256'] and left != right, 'distinct target bodies')
    fields = lambda r: [(f['offset'], f['target_va']) for f in r['relocations']]
    require(fields(row) == fields(twin) and check.validate_layout(left, right, row['relocations']),
            'collector layout and targets')
    doc.update(controls=controls, twin=hex(twin['start']))
    check_frames(node, default, outlined, doc)
    return bodies+extra, doc


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    node = (ROOT/'artifacts/node/115/hl-node').read_bytes()
    require(digest(node) == v.SHA, 'node digest')
    bounds = {f['start']: f['end'] for f in v.eh_frame_records(node, v.sections(node))[1]}
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as tmp:
        result = compare(Path(tmp)/'one', node, bounds)
        require(result == compare(Path(tmp)/'two', node, bounds), 'clean build drift')
    for name, data in [('bodies.bin', result[0]), ('records.json', (json.dumps(result[1], indent=2)+'\n').encode())]:
        if args.write:
            (HERE/name).write_bytes(data)
        require((HERE/name).read_bytes() == data, name)
    print('Two identical results. All flips, omissions, redirects and truncations rejected. Collector twin confirmed.')


if __name__ == '__main__':
    main()
