"""RE-005 #3912. Compare the pretty JSON writers of AbstractionKind and of the L1Map that holds sets of it with node #115.

check.py                     replay comparison.json and bodies.bin against the target
check.py --build DIR [--write]  compile harness/ once per feature in a new DIR, compare, then replay
check.py --register          write the windows
"""
import argparse
import importlib.util
import json
import os
import re
import shutil
import struct
import subprocess
from pathlib import Path

if not __debug__:
    raise SystemExit('assertions required')
HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('buffered_readers', HERE.parent / 'RE-005-i3912-buffered-dex-vote-match/check.py')
M = importlib.util.module_from_spec(spec)
spec.loader.exec_module(M)
R, U = M.R, M.U
R.CRATE = 'abstraction_kind_pretty'
REL, PREFIX = HERE.relative_to(R.ROOT).as_posix(), 'node115-aw-abstraction-kind-pretty-'
# Feature: (enum writer, L1Map writer, caller of the L1Map writer). One set per crate that holds a copy.
COPIES = {
    'perp-apart': (0x4d94790, 0x5024f00, 0x50a1410),
    'others-apart': (0x2416ea0, 0x25853e0, 0x2593300),
    'pretty-only': (0x3c2a670, 0x461fc60, 0x46606f0),
}
# Every one of these must be an operand. Which variant writes which follows from the jump table, compared entry by entry.
NAMES = [b'ActivateDexAbstraction', b'ActivateUnifiedAccount', b'AllBoleTokens', b'Pdi', b'Perp', b'Spot', b'Token']
RUSTFLAGS = '-C save-temps -C llvm-args=-import-instr-limit=60'


def compile_copy(folder, feature):
    env = dict(os.environ, CARGO_TARGET_DIR=str(folder / 'target'), RUSTFLAGS=RUSTFLAGS)
    subprocess.run(['cargo', '+1.95.0', 'build', '--release', '--offline', '--locked', '--quiet', '--jobs', '4', '--features', feature,
                    '--manifest-path', str(HERE / 'harness/Cargo.toml')], env=env, check=True, stderr=subprocess.DEVNULL)
    out, deps = folder / feature, folder / 'target/release/deps'
    out.mkdir()
    for path in deps.glob('abstraction_kind_pretty-*.rcgu.o'):
        shutil.move(path, out / path.name)
    for path in deps.glob('*.rcgu.*'):
        path.unlink()
    return M.Build(out)


def texts(row):
    return sorted(bytes.fromhex(w[1]) for _, w in row[2] if w[0] == 'bytes')


def pick(build):
    """The pretty enum writer, and the collect_seq instance that calls it."""
    writers = [r for r in build.functions if 'Serialize$u20$for$u20$abstraction_kind_pretty..AbstractionKind' in r[0]]
    # The pretty writer is the one that puts a line feed after '{'.
    pretty, = [r for r in writers if bytes.fromhex('c604280a') in r[1]]
    pairs = [r for r in build.functions if 'collect_seq' in r[0] and any(w == ('symbol', pretty[0]) for _, w in r[2])]
    pair, = pairs
    return pretty, pair


def collect(folder):
    image, accepted, meta, helpers = R.Image(R.NODE.read_bytes()), {}, {}, {}
    folder.mkdir()
    for feature, starts in COPIES.items():
        build = compile_copy(folder, feature)
        for start, row, basis in zip(starts, pick(build), ('literals', 'code')):
            name, body, ops, path = row
            frame, = [f for f in U.object_frames(M.OBJ.Object(path.read_bytes()), {len(body)}) if f[0] == name]
            assert frame[1] == body and not frame[5]
            accepted[start] = row[:3], basis
            meta[hex(start)] = dict(cie=frame[3].hex(), cfi=frame[4].hex(), constants=M.constants(row))
            for field, (kind, value) in ops:
                if kind == 'symbol' and value in build.named and field['kind'] != R.GOTPCREL:
                    options = build.named[value]
                    row = next((r for r in options if r[3] == path), options[0])
                    helpers[hex(image.operand(start, field['offset']))] = dict(
                        symbol=R.short(value), body=row[1].hex(), relocations=[f for f, _ in row[2]])
    records, blob = R.records(image, accepted, b'')
    return dict(R.pack(records), unwind=meta, helpers=helpers), blob


def check(document, blob):
    image, frames = R.Image(R.NODE.read_bytes()), U.Frames(M.D.read_target(R.NODE.read_bytes()))
    stored = R.unpack(document)
    by_start = {r['start']: r for r in stored}
    assert sorted(by_start) == sorted(s for starts in COPIES.values() for s in starts[:2])
    print('node #115', R.SHA)
    print('totals', json.dumps(R.measure(image, stored, blob)))
    fixed_total = fields_total = 0
    for feature, (enum, pair, caller) in COPIES.items():
        for start, above in ((enum, pair), (pair, caller)):
            r = by_start[start]
            size, fields = r['end'] - start, r['relocations']
            body, target = blob[r['source_offset']:][:size], image.body(start)
            meta, frame = document['unwind'][hex(start)], frames.get(start)
            assert frame['size'] == size and not frame['lsda']
            assert U.compare(frame, frames.read, bytes.fromhex(meta['cie']), bytes.fromhex(meta['cfi']), None) == 0
            result = R.compare(body, target, fields)
            assert result['relocation_qualified'] and M.masked_equal(body, target, fields)
            code = image.body(above)
            sites = [i for i in range(len(code) - 4) if code[i] == 0xe8 and image.operand(above, i + 1) == start]
            assert len(sites) == 1
            called = {}
            for f, (kind, value) in zip(fields, r['refers']):
                assert f['width'] == 4 and body[f['offset']:f['offset'] + 4] == bytes(4)
                if kind == 'symbol':
                    where = image.operand(start, f['offset'])
                    called.setdefault(value, set()).add(image.pointers.get(where, 'import') if f['kind'] == R.GOTPCREL else where)
            for off, (raw, links) in meta['constants'].items():
                assert raw == 'location'
                at = image.operand(start, int(off))
                length, line, column = struct.unpack('<QII', image.at(at + 8, 16))
                assert [line, column] == links[1:]
                assert image.at(image.pointers[at], length).decode().endswith('/z_vendor/' + links[0])
            if start == enum:
                words = {bytes.fromhex(v) for k, v in r['refers'] if k == 'bytes'}
                assert words == set(NAMES)
            else:
                symbol = by_start[enum]['symbol']
                assert called[symbol] == {enum}
                # B-tree nodes: parent, 11 keys, 11 values, parent index, length. The offset of the length gives the sizes of
                # a key and a value: 20 and 24 bytes for the rows, 16 and none for the set.
                for name, length in (('9tree_next', 8 + 11 * (20 + 24) + 2), ('Iterator$GT$4next', 8 + 11 * 16 + 2)):
                    (callee,), = [w for v, w in called.items() if v.endswith(name)]
                    assert image.body(callee).count(struct.pack('<I', length)) == 3
            for i in range(size):
                changed = body[:i] + bytes([body[i] ^ 1]) + body[i + 1:]
                assert M.masked_equal(changed, target, fields) == any(f['offset'] <= i < f['offset'] + 4 for f in fields)
            assert not R.compare(body, target, fields[1:])['relocation_qualified']
            assert not M.masked_equal(body, image.at(start + 1, size), fields)
            fixed = result['equal_non_relocation_bytes']
            fixed_total, fields_total = fixed_total + fixed, fields_total + len(fields)
            print(f"{start:#x}..{r['end']:#x} {feature} {'enum' if start == enum else 'map'} call {above + sites[0]:#x} FDE {frame['fde']:#x} "
                  f"target {R.digest(target)} body {R.digest(body)} raw {result['raw_equal_bytes']} "
                  f"fixed {fixed}/{size - 4 * len(fields)} fields {len(fields)}")
            for value, where in sorted(called.items()):
                print('   calls', re.sub(r'^_ZN', '', value)[-60:], *sorted(w if isinstance(w, str) else hex(w) for w in where))
    print('fixed', fixed_total, 'fields', fields_total)
    for address, h in sorted(document['helpers'].items()):
        body, target = bytes.fromhex(h['body']), image.body(int(address, 16))
        same = M.masked_equal(body, target, h['relocations'])
        print('callee', address, re.sub('^_ZN', '', h['symbol'])[-60:],
              'equal outside relocations' if same else 'differs in this build', len(body), len(target))


def register(document):
    image, enums = R.Image(R.NODE.read_bytes()), {c[0] for c in COPIES.values()}
    evidence, shards = f'{REL}/comparison.json', {}
    taken = [(w['start'], w['end']) for w in R.load_registry(R.ROOT)['windows']
             if w['target'] == 'node115' and not w['id'].startswith(PREFIX)]
    for r in R.unpack(document):
        start, end = r['start'], r['end']
        assert not any(a < end and start < b for a, b in taken), hex(start)
        enum = start in enums
        label = ('Serialize for AbstractionKind, pretty JSON' if enum else
                 'serde_json pretty collect_seq over L1Map rows of a 20-byte key and a set of AbstractionKind')
        window = dict(id=f'{PREFIX}{start:x}', label=f'{label} ({start:#x})', component='exchange' if enum else 'foundation',
                      **({} if enum else {'dependency': 'vendored-crates'}), target='node115', start=start, end=end,
                      target_body_sha256=R.digest(image.body(start)),
                      source=dict(path=f'{REL}/bodies.bin', encoding='binary', offset=r['source_offset'], body_sha256=r['source_body_sha256']),
                      source_kind='first-party clean-room rebuild' if enum else 'published-crate rebuild',
                      boundary_basis='Complete #115 .text FDE; CFI, call graph and referents agree',
                      evidence=evidence, relocations=dict(path=evidence, pointer=['sources', r['source'], 'relocations']))
        shards.setdefault('fp-exchange.json' if enum else 'dep-vendored-crates-06.json', []).append(window)
    for name, rows in shards.items():
        path = R.ROOT / 'research/byte-windows' / name
        shard = json.loads(path.read_text(encoding="utf-8"))
        shard['windows'] = [w for w in shard['windows'] if not w['id'].startswith(PREFIX)] + rows
        path.write_text(json.dumps(shard, separators=(',', ':'), ensure_ascii=False) + '\n', encoding="utf-8")
        print('registered', name, len(rows), sum(w['end'] - w['start'] for w in rows))
    pins = json.loads((R.ROOT / 'research/byte-windows.json').read_text(encoding="utf-8"))['evidence_sha256']
    for name in ('comparison.json', 'bodies.bin'):
        pins[f'{REL}/{name}'] = R.digest((HERE / name).read_bytes())
    M.replace_windows(R.ROOT, {}, pins)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--build', type=Path)
    ap.add_argument('--write', action='store_true')
    ap.add_argument('--register', action='store_true')
    args = ap.parse_args()
    js, binary = HERE / 'comparison.json', HERE / 'bodies.bin'
    if args.build:
        document, blob = collect(args.build.resolve())
        text = json.dumps(document, separators=(',', ':')) + '\n'
        if args.write:
            js.write_text(text, encoding="utf-8")
            binary.write_bytes(blob)
        assert js.read_text(encoding="utf-8") == text and binary.read_bytes() == blob, 'the build differs from the stored result'
    document = json.loads(js.read_text(encoding="utf-8"))
    check(document, binary.read_bytes())
    if args.register:
        register(document)


if __name__ == '__main__':
    main()
