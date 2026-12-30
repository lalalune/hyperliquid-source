#!/usr/bin/env python3
"""Twelve MessagePack writers of the bridge in node #115, compiled with unedited rmp and rmp-serde (issue #3917).

  verify.py                     no build: check records.json and bodies.bin against #115, with negative controls
  verify.py --build A B         two clean builds of the probe in the new directories A and B, at the same time
  verify.py --build A B --write store the result
  verify.py --register          point the registry rows at these bodies

Node #115 is parsed as data and never executed. No built program is run.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
REL = 'research/work-items/' + HERE.name
sys.path.insert(0, str(ROOT / 'tools'))
from byte_progress import compare  # noqa: E402
import unwind_compare_115 as uc  # noqa: E402
from unwind_registry import frame_digest  # noqa: E402

PLAIN, ADDRESS = 'plain', 'address'
# build: cargo features. All with 16 units and no other setting.
BUILDS = {PLAIN: '', ADDRESS: 'address'}
STATE = 'bridge::UniqueKeyState<%s, [u8; 32], [u8; 20], %s>'
# start: build, Rust type whose Serialize::serialize it is. For the four marked rows only the shape of the vote value is known, not its type.
WRITERS = {
    0x367d890: (PLAIN, STATE % ('()', '()')),  # shape
    0x367e750: (PLAIN, STATE % ('primitive_types::H256', '()')),
    0x367ee80: (PLAIN, STATE % ('()', '()')),
    0x367f100: (PLAIN, STATE % ('primitive_types::H256', '()')),  # shape
    0x3680740: (PLAIN, STATE % ('vt_probe::WithdrawalVote', '()')),
    0x36811f0: (PLAIN, STATE % ('()', 'vt_probe::bridge::Sig')),
    0x3682ea0: (PLAIN, STATE % ('vt_probe::DepositVote', '()')),
    0x3683170: (PLAIN, STATE % ('primitive_types::H256', '()')),  # shape
    0x44d39a0: (PLAIN, 'DepositVote'),
    0x44d6240: (PLAIN, 'WithdrawalVote'),
    0x536a470: (ADDRESS, STATE % ('vt_probe::WithdrawalVote', '()')),
    0x536b800: (PLAIN, STATE % ('primitive_types::H256', '()')),  # shape
}
# build, payload type: the function that a call to its writer must reach
PAYLOADS = {(b, t): s for s, (b, t) in WRITERS.items() if 'bridge' not in t}
PAYLOADS[ADDRESS, 'WithdrawalVote'] = 0x5afe850  # matched in RE-011-i3917-bridge-plain-serde-json


def _strict_object_pairs_213_2104(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def require(ok, message):
    if not ok:
        raise SystemExit('plain-writers: ' + message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def plain(names):
    """Readable names without crate hashes."""
    out = subprocess.run(['c++filt', '-s', 'rust'], input='\n'.join(names) + '\n', text=True, capture_output=True, check=True).stdout.splitlines()
    out = [re.sub(r'\[[0-9a-f]{1,16}\]', '', x).replace(': usize', '') for x in out]
    return [re.sub(r'anon\.[0-9a-f]{32}\.\d+(\.llvm\.\d+)?', 'anon', x) for x in out]


def build(out):
    require(not out.exists(), f'{out} exists')
    out.mkdir(parents=True)

    def one(key):
        env = dict(os.environ, CARGO_TARGET_DIR=str((out / key).resolve()), CARGO_BUILD_JOBS='4', CARGO_INCREMENTAL='0',
                   RUSTFLAGS='-Csave-temps -Csymbol-mangling-version=v0')
        with (out / (key + '.log')).open('w') as log:
            status = subprocess.run(['cargo', '+1.95.0', 'build', '-q', '--release', '--offline', '--locked', '--target', 'x86_64-unknown-linux-gnu',
                                     '--manifest-path', REL + '/probe/Cargo.toml', '--features', BUILDS[key]], cwd=ROOT, env=env, stderr=log).returncode
        require(status == 0, f'cargo status {status}, see {out}/{key}.log')
    with ThreadPoolExecutor(2) as pool:
        list(pool.map(one, BUILDS))
    return out


class Target:
    def __init__(self):
        self.raw = (ROOT / uc.TARGET).read_bytes()
        require(sha(self.raw) == uc.SHA256, 'node digest')
        self.image = uc.Image(self.raw, uc.TARGET_NAMES)

    def read(self, va, size):
        for s in self.image.secs.values():
            if s['address'] and s['address'] <= va and va + size <= s['address'] + s['size']:
                return self.raw[s['offset'] + va - s['address']:][:size]
        raise SystemExit(f'plain-writers: {va:#x} is in no section')

    def code(self, start):
        return self.image.body(start, self.image.fdes[start]['end'] - start)


def destination(code, start, at):
    return start + at + 4 + struct.unpack_from('<i', code, at)[0]


def extract(out, target):
    found = {}
    for key in BUILDS:
        wanted = {s: '<vt_probe::%s as serde_core::ser::Serialize>::serialize::' % t for s, (k, t) in WRITERS.items() if k == key}
        objects, defined = [], {}
        for path in sorted((out / key).glob('x86_64-unknown-linux-gnu/release/deps/vtmain*.rcgu.o')):
            raw = path.read_bytes()
            if raw[:4] == b'\x7fELF':
                obj = uc.Object(raw)
                objects.append(obj)
                for i, (_, _, section, value, size) in enumerate(obj.syms):
                    if section and section < len(obj.sh) and obj.symbol(i):
                        defined.setdefault(obj.symbol(i), (obj, section, value, size))
        for obj in objects:
            functions = [f for f in obj.functions() if f[3] in {len(target.code(s)) for s in wanted}]
            for name, (_, section, offset, size) in zip(plain([f[0][0] for f in functions]), functions):
                for start in wanted:
                    code = target.code(start)
                    if size != len(code) or not name.startswith(wanted[start]):
                        continue
                    body = obj.section(section)[offset:offset + size]
                    rels = [(at - offset, r) for at, r in sorted(obj.relocations(section).items()) if offset <= at < offset + size]
                    symbols = plain([obj.symbol(s) for _, (_, s, _) in rels])
                    fields = [dict(offset=at, width=4, kind=k, addend=a, symbol=n) for (at, (k, _, a)), n in zip(rels, symbols)]
                    if not compare(body, code, fields)['relocation_qualified']:
                        continue
                    frame, texts = obj.frame(section, offset), {}
                    require(uc.cause(frame, target.image.frame(start)) == 'equal', f'{start:#x}: unwind record')
                    for at, (kind, sym, add) in rels:
                        _, _, where, value, length = obj.syms[sym]
                        holder = obj
                        if kind == 2 and not where:  # a constant that ThinLTO left in another object
                            require(obj.symbol(sym) in defined, f'{start:#x}: constant defined nowhere')
                            holder, where, value, length = defined[obj.symbol(sym)]
                        if kind != 2 or not holder.section_name(where).startswith('.rodata'):
                            continue
                        text = holder.section(where)[value + add + 4:value + length if length else None]
                        require(target.read(destination(code, start, at), len(text)) == text, f'{start:#x}: another constant at +{at}')
                        texts[at] = text.decode()
                    row = dict(build=key, symbol=name, body=body, relocations=fields, texts=texts, unwind=frame_digest(frame))
                    require(found.setdefault(start, row) == row, f'{start:#x}: two different compiled functions')
    require(set(found) == set(WRITERS), f'not found: {[hex(a) for a in WRITERS if a not in found]}')
    return found


def report(found, target):
    blob, rows, places = b'', [], {}
    for start in WRITERS:
        r, code = found[start], target.code(start)
        if r['body'] not in places:
            places[r['body']] = len(blob)
            blob += r['body']
        rows.append(dict(start=start, end=start + len(code), component='bridge', build=r['build'], symbol=r['symbol'], source_offset=places[r['body']],
                         source_body_sha256=sha(r['body']), target_body_sha256=sha(code), unwind=dict(result='equal', record=r['unwind']),
                         texts={str(k): v for k, v in r['texts'].items()}, relocations=r['relocations']))
    return blob, json.dumps(dict(target_sha256=uc.SHA256, compiler='rustc 1.95.0', builds=BUILDS, records=rows), indent=1) + '\n'


def check(target):
    blob, document = (HERE / 'bodies.bin').read_bytes(), json.loads((HERE / 'records.json').read_text(), object_pairs_hook=_strict_object_pairs_213_2104)
    require(document['target_sha256'] == uc.SHA256 and [r['start'] for r in document['records']] == list(WRITERS), 'other records')
    total = flips = missing = 0
    calls = {}
    for r in document['records']:
        start, size = r['start'], r['end'] - r['start']
        code, body, fields = target.code(start), blob[r['source_offset']:][:size], r['relocations']
        require(len(code) == size and sha(code) == r['target_body_sha256'] and sha(body) == r['source_body_sha256'], f'{start:#x}: body digest')
        result = compare(body, code, fields)
        require(result['relocation_qualified'], f'{start:#x}: bytes differ outside the fields')
        inside = {f['offset'] + i for f in fields for i in range(4)}
        for at in sorted(set(range(size)) - inside):
            require(body[at] ^ 1 != code[at], f'{start:#x}: changed byte {at} accepted')
            flips += 1
        for i, f in enumerate(fields):
            if body[f['offset']:][:4] != code[f['offset']:][:4]:
                require(not compare(body, code, fields[:i] + fields[i + 1:])['relocation_qualified'], f'{start:#x}: missing field {i} accepted')
                missing += 1
        require(frame_digest(target.image.frame(start)) == r['unwind']['record'], f'{start:#x}: unwind record')
        for at, text in r['texts'].items():
            require(target.read(destination(code, start, int(at)), len(text)) == text.encode(), f'{start:#x}: text at +{at}')
        for f in fields:
            if f['kind'] == 4:
                to = destination(code, start, f['offset'])
                calls.setdefault((r['build'], f['symbol']), {}).setdefault(to, []).append(start)
                for (key, name), own in PAYLOADS.items():
                    if key == r['build'] and f['symbol'].startswith(f'<vt_probe::{name} as '):
                        require(to == own, f'{start:#x}: calls the writer of {name}, #115 calls {to:#x}')
        total += size
        print(f"{start:#x} {size} B equal outside {len(fields)} fields; texts {' '.join(r['texts'].values())}; unwind record equal; {r['build']}")
    for (key, name), to in sorted(calls.items()):
        if name.startswith(('rmp::', '<&mut rmp_serde')) and 'collect_seq' not in name:
            print(f"{key}: {name[:90]} -> {' '.join(f'{a:#x}' for a in sorted(to))}")
    print(f'{len(WRITERS)} writers, {total} bytes; {flips} changed bytes and {missing} missing fields rejected')


def register():
    """The rows keep id, label, owner and the replaced candidate; only the compiled source and its evidence change. The relocation packet fills them next."""
    records = {r['start']: (i, r) for i, r in enumerate(json.loads((HERE / 'records.json').read_text())['records'])}
    index = ROOT / 'research/byte-windows.json'
    main = json.loads(index.read_text())
    pins, seen = main['evidence_sha256'], set()
    for name in main['shards']:
        path = ROOT / name
        text = path.read_text()
        document, hit = json.loads(text), False
        for i, old in enumerate(document.get('windows', [])):
            if old['target'] != 'node115' or old['start'] not in records:
                continue
            n, r = records[old['start']]
            require(REL not in old['source']['path'] and old['end'] == r['end'], f"{old['start']:#x}: registered already, or another extent")
            new = {k: v for k, v in old.items() if k not in ('relocations', 'prior_candidate')}
            new.update(source=dict(path=REL + '/bodies.bin', encoding='binary', offset=r['source_offset'], length=r['end'] - r['start'],
                                   body_sha256=r['source_body_sha256']), evidence=REL + '/records.json', prior_candidate=old,
                       relocations=dict(path=REL + '/records.json', pointer=['records', n, 'relocations']))
            document['windows'][i], hit = new, True
            seen.add(old['start'])
        if hit:
            styles = [s for s in (dict(indent=2), dict(indent=1), dict(separators=(',', ':')))
                      if json.dumps(json.loads(text), ensure_ascii=text.isascii(), **s) == text.rstrip('\n')]
            out = json.dumps(document, ensure_ascii=text.isascii(), **(styles or [dict(indent=2)])[0]) + ('\n' if text.endswith('\n') else '')
            require(name not in pins or pins[name] == sha(text.encode()), 'the index pins other bytes of ' + name)
            if name in pins:
                pins[name] = sha(out.encode())
            path.write_text(out)
    require(seen == set(records), f'rows not found: {[hex(a) for a in set(records) - seen]}')
    for file in ('bodies.bin', 'records.json'):
        pins[f'{REL}/{file}'] = sha((HERE / file).read_bytes())
    index.write_text(json.dumps(main, separators=(',', ':')) + '\n')
    print(f'{len(seen)} rows point at {REL}')


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--build', nargs=2, type=Path, metavar=('A', 'B'))
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--register', action='store_true')
    args = parser.parse_args()
    target = Target()
    if args.build:
        with ThreadPoolExecutor(2) as pool:
            first, second = (report(extract(d, target), target) for d in pool.map(build, args.build))
        require(first == second, 'two clean builds differ')
        if args.write:
            (HERE / 'bodies.bin').write_bytes(first[0])
            (HERE / 'records.json').write_text(first[1])
        require(((HERE / 'bodies.bin').read_bytes(), (HERE / 'records.json').read_text()) == first, 'the build gives another result')
        print('two clean builds agree with the stored result')
    check(target)
    if args.register:
        register()


if __name__ == '__main__':
    main()
