"""Rebuild the BookFlags JSON caller and its signed field writer from Rust.

Default mode checks the two compiler extracts. --rebuild repeats both Linux
builds with new target directories, --write updates only this packet's files.
"""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import platform
import re
import runpy
import shutil
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
OLD = HERE.parent / 'RE-010-p15-bookflags-abci-copy'
TOOLS = runpy.run_path(str(OLD / 'compare.py'))
TARGET = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
CALLER, FIELD, NUMBER = 0x3699620, 0x37ba570, 0x41d5380
JSON = ROOT / 'src/node-runtime/vendor/serde_json-1.0.154'
ITOA = ROOT / 'src/node115-risk-question-entry/vendor/itoa-1.0.11'
CARGO = ['cargo', '+1.95.0', 'build', '--release', '--offline', '--locked']
EXTRA = """
// One more signed scalar user of the JSON writer. No other BookFlags fields change.
pub struct Signed(pub i64);
impl Serialize for Signed {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_i64(self.0)
    }
}
"""


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha(data):
    return sha256(data).hexdigest()


def replace(path, old, new):
    s = path.read_text(encoding="utf-8")
    require(s.count(old) == 1, f'expected one {old!r} in {path.name}')
    path.write_text(s.replace(old, new), encoding="utf-8")


def prepare(tmp, variant):
    h = tmp / 'harness'
    shutil.copytree(OLD / 'harness', h)
    manifest = h / 'Cargo.toml'
    manifest.write_text(manifest.read_text(encoding="utf-8").replace('../../../../src/', str(ROOT / 'src') + '/'), encoding="utf-8")
    if variant == 'caller':
        shutil.copytree(JSON, tmp / 'serde_json')
        replace(manifest, str(JSON), '../serde_json')
        replace(tmp / 'serde_json/src/ser.rs',
                '#[inline]\n    fn write_i64<W>', '#[inline(never)]\n    fn write_i64<W>')
    elif variant == 'writer':
        replace(manifest, str(ROOT / 'src/node-runtime/vendor/itoa-1.0.19'), str(ITOA))
        replace(h / 'Cargo.lock', 'version = "1.0.19"', 'version = "1.0.11"')
        lib = h / 'l/src/lib.rs'
        replace(lib, 'pub struct Others2 {', 'pub struct Others2 {\n    pub amount: Signed,')
        lib.write_text(lib.read_text(encoding="utf-8") + EXTRA, encoding="utf-8")
    else:
        raise ValueError('variant')
    return h


def canonical(name):
    # Disambiguators and private ThinLTO suffixes incorporate the checkout path.
    return re.sub(r'\.llvm\.\d+$', '', TOOLS['plain'](name))


def fields_of(fields):
    result = []
    for f, (kind, value) in fields:
        value = canonical(value) if kind == 'symbol' else value if kind == 'bytes' else None
        result.append(dict(f, referent=[kind, value]))
    return result


def build(image, variant, base):
    with tempfile.TemporaryDirectory(dir=base) as s:
        tmp = Path(s)
        harness = prepare(tmp, variant)
        out = tmp / 'target'
        env = dict(os.environ, CARGO_HOME=str(tmp / 'empty'), CARGO_NET_OFFLINE='true',
                   CARGO_TARGET_DIR=str(out), CARGO_INCREMENTAL='0',
                   RUSTFLAGS='-C save-temps -C symbol-mangling-version=v0')
        subprocess.run(CARGO, cwd=harness, env=env, check=True, stdout=subprocess.DEVNULL)
        candidates = {'caller': set(), 'writer': set()}
        shared = {}
        functions = []
        for obj in sorted((out / 'release/deps').glob('*.rcgu.o')):
            if obj.read_bytes()[:4] != b'\x7fELF':
                continue
            rows, exports = TOOLS['RE010'].read_object(obj)
            shared.update(exports)
            if obj.name.startswith('state_serializers'):
                functions.extend(rows)
        for symbol, body, fields in functions:
            if '15PrettyFormatter' not in symbol:
                continue
            if '9BookFlags' in symbol and '9serialize' in symbol:
                name = 'caller'
            elif '15serialize_fieldx' in symbol and any(w == ('bytes', '706d61') for _, w in fields):
                name = 'writer'
            else:
                continue
            if name == 'writer':
                fields = [(f, shared[w[1]](f['addend']) if f['kind'] == 2 and w[0] == 'symbol'
                           and w[1] in shared else w) for f, w in fields]
            candidates[name].add((canonical(symbol), bytes(body), json.dumps(fields_of(fields), sort_keys=True)))
        print(variant, {k: sorted(len(b) for _, b, _ in v) for k, v in candidates.items()}, flush=True)
        require(len(candidates[variant]) == 1, 'ambiguous or missing ' + variant)
        (sym, body, raw), = candidates[variant]
        fields = json.loads(raw)
        address = CALLER if variant == 'caller' else FIELD
        target = image.body(address)
        got = TOOLS['compare'](target, body, fields)
        row = dict(start=address, end=address + len(body), symbol=sym, variant=variant,
                   source_body_sha256=sha(body), target_body_sha256=sha(target), relocations=fields,
                   constants=TOOLS['constants'](image, address, fields), **got)
        print(variant, got, flush=True)
        return row, body


def rebuild(image, base):
    require(platform.system() == 'Linux' and platform.machine() == 'x86_64', 'Linux x86-64 required')
    subprocess.run(['rustc', '+1.95.0', '-Vv'], check=True)
    rows, blob = [], bytearray()
    for variant in ('caller', 'writer'):
        row, body = build(image, variant, base)
        row['source_offset'] = len(blob)
        blob.extend(body)
        rows.append(row)
    return dict(target_sha256=TARGET, bodies_sha256=sha(blob), records=rows), bytes(blob)


def verify(image, doc, blob):
    require(doc['target_sha256'] == TARGET and sha(image.data) == TARGET, 'target digest')
    require(len(blob) == 1327 and doc['bodies_sha256'] == sha(blob), 'extract')
    old = json.loads((OLD / 'comparison.json').read_bytes())
    prior, = [r for r in old['records'] if r['start'] == CALLER]
    require(prior['differing_offsets'] == [462], 'previous result')
    require(len(doc['records']) == 2, 'record count')
    caller, writer = doc['records']
    require(caller['symbol'] == prior['symbol'] and caller['relocations'] == prior['relocations'],
            'changed caller symbol or relocation')
    layout = [(23, 2), (33, 4), (91, 4), (132, 9), (141, 2), (148, 2), (159, 9), (183, 4)]
    require([(f['offset'], f['kind']) for f in writer['relocations']] == layout, 'writer relocation layout')
    for row, variant, start, offset, size, raw, field_bytes in (
            (caller, 'caller', CALLER, 0, 1134, 979, 180), (writer, 'writer', FIELD, 1134, 193, 164, 32)):
        target = image.body(start)
        body = blob[offset:offset + size]
        require((row['start'], row['end'], row['source_offset'], row['variant']) ==
                (start, image.ends[start], offset, variant) and len(target) == size, 'extent')
        require(sha(body) == row['source_body_sha256'] and sha(target) == row['target_body_sha256'], 'body digest')
        fields = row['relocations']
        require(all(f['addend'] == -4 and f['width'] == 4 for f in fields), 'field width or addend')
        measured = TOOLS['compare'](target, body, fields)
        require(measured == dict(raw_equal_bytes=raw, masked_bytes=field_bytes, differing_offsets=[]),
                'difference outside unplaced fields')
        require(all(row[key] == value for key, value in measured.items()), 'comparison counts')
        require(TOOLS['constants'](image, start, fields) == row['constants'], 'data report')
        require(all(c['equal'] for c in row['constants']), 'different read-only bytes')
    require(len(caller['constants']) == 18 and writer['constants'][0]['bytes'] == '706d61', 'keys')
    before = (OLD / 'bodies.bin').read_bytes()[prior['source_offset']:prior['source_offset'] + 1134]
    require([i for i, (a, b) in enumerate(zip(before, blob)) if a != b] == [462], 'prior delta')
    require(blob[461:468].hex() == '488bb328010000', 'signed field load')
    for row, operand, dest, name in ((caller, 474, FIELD, '15serialize_fieldx'),
                                     (writer, 91, NUMBER, '13serialize_i64')):
        f, = [f for f in row['relocations'] if f['offset'] == operand]
        kind, symbol = f['referent']
        require(kind == 'symbol' and name in symbol and f['kind'] == 4, 'wrong symbol')
        if dest == FIELD:
            require(symbol == writer['symbol'], 'writer reference')
        require(image.body(row['start'])[operand - 1] == 0xe8 and image.operand(row['start'], operand) == dest,
                'call displacement')
    require(len(image.body(NUMBER)) == 474, 'signed writer FDE')


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--rebuild', action='store_true')
    ap.add_argument('--write', action='store_true')
    args = ap.parse_args()
    image = TOOLS['image']()
    record, binary = HERE / 'records.json', HERE / 'bodies.bin'
    if args.rebuild or args.write:
        base = ROOT / 'work'
        base.mkdir(exist_ok=True)
        first = rebuild(image, base)
        verify(image, *first)
        require(first == rebuild(image, base), 'repeated builds disagree')
        if args.write:
            record.write_text(json.dumps(first[0], indent=2) + '\n', encoding="utf-8")
            binary.write_bytes(first[1])
        require(first == (json.loads(record.read_bytes()), binary.read_bytes()), 'committed extracts')
        print('Both variants reproduced twice from empty Cargo homes.')
    doc, blob = json.loads(record.read_bytes()), binary.read_bytes()
    verify(image, doc, blob)
    for row in doc['records']:
        print(hex(row['start']), row['variant'], 'size', row['end'] - row['start'],
              'raw', row['raw_equal_bytes'], 'unplaced bytes', row['masked_bytes'],
              'constant matches', len(row['constants']))
    print('Matched 1,115 fixed bytes, 53 unplaced fields. Separate builds. No linked equivalence.')


if __name__ == '__main__':
    main()
