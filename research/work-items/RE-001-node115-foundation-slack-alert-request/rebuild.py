"""Replay or rebuild the Slack alert request polls of node #115 (never executed, nothing is sent).

Without arguments: replay the stored bodies against the target and run the negative controls.
--build DIR [--write]: set up the harness in the new directory DIR, compile both configurations and compare with
(or replace) the stored result. --write also registers the windows. Offline; all sources are on this machine.

The comparison is that of RE-012-node115-state-encoders/engine.py with three additions that these functions need:
- a GOTTPOFF site that the node's linker relaxed to an immediate (named relaxation gottpoff-ie-le, checked by
  tools/byte_progress.py); every such site of one symbol must have one thread-pointer offset;
- a literal that an instruction loads is compared in the width of the load, because the compiler merges constants;
- references into a data object (addend other than -4) are recorded, not resolved.
"""
import argparse
import collections
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
from pathlib import Path

from capstone import CS_ARCH_X86, CS_MODE_64, Cs

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-012-node115-state-encoders'))
import engine as E  # noqa: E402

FIXED = Path('/tmp/node115-re001-slack-request')  # cargo hashes dependency paths into crate names, which order the units
CRATES = Path.home() / '.cargo/registry/cache'
TPOFF = 22
MD = Cs(CS_ARCH_X86, CS_MODE_64)
MD.detail = True


def loads(body, fields):
    """Width of the memory operand at each literal field, None for an address (lea)."""
    out, at = {}, {f['offset'] for f, w in fields if w[0] == 'bytes'}
    for x in MD.disasm(body, 0):
        here = x.address + x.disp_offset
        if x.disp_offset and here in at:
            out[here] = None if x.mnemonic == 'lea' else next(o.size for o in x.operands if o.type == 3)
    return out


def check(image, start, body, fields):
    """Number of equal literal operands, or None if the target function is not this source."""
    target = image.body(start)
    if len(target) != len(body):
        return None
    masked = {f['offset'] + i for f, _ in fields for i in range(-3 if f['kind'] == TPOFF else 0, 4)}
    if any(a != b for i, (a, b) in enumerate(zip(body, target)) if i not in masked):
        return None
    try:
        if not E.compare(body, target, [f for f, _ in fields])['relocation_qualified']:
            return None
    except ValueError:
        return None
    width, seen, equal = loads(body, fields), {}, 0
    for f, w in fields:
        at = f['offset']
        if w[0] == 'symbol' and (f['kind'] in E.CALLS or f['kind'] == TPOFF):
            value = int.from_bytes(target[at:at + 4], 'little', signed=True) if f['kind'] == TPOFF else image.callee(start, f)
            if seen.setdefault((f['kind'] == TPOFF, w[1]), value) != value:
                return None
        elif w[0] == 'bytes' and width.get(at):
            if image.at(image.operand(start, at), width[at]) != bytes.fromhex(w[1])[:width[at]]:
                return None
            equal += 1
        elif f['addend'] == -4 or w[0] != 'data':
            agrees = E.S.refers(image, start, at, w)
            if agrees is False:
                return None
            equal += agrees is True
    return equal


def crate(name, digest, into):
    path = next(CRATES.glob(f'*/{name}.crate'))
    E.require(hashlib.sha256(path.read_bytes()).hexdigest() == digest, f'{name}: other crate file')
    with tarfile.open(path) as tar:
        tar.extractall(into.parent, filter='data')
    (into.parent / name).rename(into)
    for extra in ('Cargo.lock', 'Cargo.toml.orig', '.cargo_vcs_info.json'):
        (into / extra).unlink(missing_ok=True)


def setup(directory, packet, edit=None):
    """Harness with the two patched hyper crates next to it; edit(directory) may change the copied source."""
    shutil.copytree(HERE / 'harness', directory)
    for name, digest in packet['crates'].items():
        crate(name, digest, directory / (name.rsplit('-', 1)[0] + '-fork'))
    subprocess.run(['patch', '-p1', '-s', '-i', str(E.ROOT / packet['hyper_patch'])], check=True, cwd=directory / 'hyper-fork')
    manifest = directory / 'Cargo.toml'
    manifest.write_text(manifest.read_text(encoding="utf-8").replace('@VENDOR@', str(FIXED / 'vendor')), encoding="utf-8")
    (directory / 'vendor').symlink_to(E.ROOT / 'src/hl-node/vendor')
    if edit:
        edit(directory)


def compile_units(directory, units, target):
    """Compile with `units` codegen units for the harness crate and 4 for every dependency."""
    deps = target / 'release/deps'
    for old in [*deps.glob('*hl_hf_probe*'), *deps.glob('*.rcgu.o')]:
        old.unlink(missing_ok=True)
    manifest = directory / 'Cargo.toml'
    text = manifest.read_text(encoding="utf-8").split('[profile.release.package.hl_hf_probe]')[0]
    manifest.write_text(text + f'[profile.release.package.hl_hf_probe]\ncodegen-units = {units}\n', encoding="utf-8")
    env = dict(os.environ, RUSTFLAGS='-C save-temps', CARGO_INCREMENTAL='0', CARGO_TARGET_DIR=str(target))
    E.require(not FIXED.is_symlink(), f'{FIXED} is in use')
    FIXED.symlink_to(directory)
    try:
        done = subprocess.run(['cargo', '+1.95.0', 'build', '-q', '-j4', '--release', '--offline', '--locked', '--manifest-path',
                               str(FIXED / 'Cargo.toml')], env=env, capture_output=True, text=True)
        E.require(done.returncode == 0, 'cargo: ' + done.stderr[-3000:])  # the hyper copies only give warnings
    finally:
        FIXED.unlink()
    return list(E.functions_of(deps))


def named(fields):
    return [(dict(f, relaxation='gottpoff-ie-le') if f['kind'] == TPOFF else f, w) for f, w in fields]


def build(work, packet, image):
    setup(work / 'ws', packet)
    best = {}
    for c in packet['configurations']:
        functions = compile_units(work / 'ws', c['units'], work / 'target')
        for start in (int(a, 16) for a in c['functions']):
            hits = []
            for name, body, fields, sizes in functions:
                if E.rule(packet, name) and (literals := check(image, start, body, fields := named(fields))) is not None:
                    hits.append((name, body, fields, sizes, literals))
            E.require(len(hits) == 1, f'{start:#x}: {len(hits)} equal functions with {c["name"]}')
            name, body, fields, sizes, literals = hits[0]
            callees = []
            for f, w in fields:
                if w[0] == 'symbol' and f['kind'] in E.CALLS:
                    at = image.callee(start, f)
                    row = [E.S.short(w[1]), sizes.get(w[1]), hex(at), image.ends[at] - at if at in image.ends else None]
                    if row not in callees:
                        callees.append(row)
            best[start] = None, c['name'], name, body, fields, callees, literals
    return E.store(best)


def replay(image, records, data):
    total = collections.Counter()
    for r in records:
        body, fields = E.stored_body(r, data)
        target = image.body(r['start'])
        E.require(image.ends.get(r['start']) == r['end'], f'{r["start"]:#x} is not a whole function')
        E.require(E.digest(body) == r['source_body_sha256'], 'source body digest')
        E.require(check(image, r['start'], body, fields) == r['literals_equal'], f'{r["start"]:#x} differs')
        total.update(functions=1, bytes=len(body), literal_operands_equal=r['literals_equal'],
                     relaxed_tls_sites=sum(f['kind'] == TPOFF for f, _ in fields),
                     raw_equal_bytes=sum(a == b for a, b in zip(body, target)))
        for _, ours, _, theirs in r['callees']:
            total['callees_' + ('unsized' if None in (ours, theirs) else 'equal_size' if ours == theirs else 'other_size')] += 1
    return dict(total)


def controls(image, records, data):
    """Altered copies of each long record; every one must be rejected."""
    rejected = 0
    for r in records:
        body, fields = E.stored_body(r, data)
        tls = [i for i, (f, _) in enumerate(fields) if f['kind'] == TPOFF]
        if not tls:
            continue
        masked = {f['offset'] + i for f, _ in fields for i in range(-3, 4)}
        plain = [i for i in range(len(body)) if i not in masked]
        width = loads(body, fields)
        number = next(i for i, (f, w) in enumerate(fields) if w[0] == 'bytes' and width[f['offset']])
        string = next(i for i, (f, w) in enumerate(fields) if w[0] == 'bytes' and not width[f['offset']])
        first = fields[tls[0]][0]

        def swap(i, field, what):
            return body, fields[:i] + [(field, what)] + fields[i + 1:]

        def flipped(i):
            raw = bytes.fromhex(fields[i][1][1])
            return swap(i, fields[i][0], ('bytes', (bytes([raw[0] ^ 1]) + raw[1:]).hex()))

        prefix = first['offset'] - 1
        tries = {
            'flipped first byte': (bytes([body[0] ^ 1]) + body[1:], fields),
            'flipped middle byte': (body[:(m := plain[len(plain) // 2])] + bytes([body[m] ^ 1]) + body[m + 1:], fields),
            'truncated body': (body[:-1], fields),
            'other loaded number': flipped(number),
            'other string': flipped(string),
            'one callee for all calls': (body, [(f, ['symbol', 'one'] if w[0] == 'symbol' else w) for f, w in fields]),
            'unnamed TLS relaxation': swap(tls[0], {k: v for k, v in first.items() if k != 'relaxation'}, fields[tls[0]][1]),
            'TLS load into another register': (body[:prefix] + bytes([body[prefix] ^ 8]) + body[prefix + 1:], fields),
        }
        for what, t in tries.items():
            E.require(check(image, r['start'], *t) is None, f'{r["start"]:#x}: accepted with {what}')
            rejected += 1
    return rejected


def register(image, records, packet):
    rel = HERE.relative_to(E.ROOT).as_posix()
    rows = E.windows(image, records, packet, rel)
    (E.ROOT / packet['shard']).write_text(json.dumps(dict(schema_version=1, windows=rows), separators=(',', ':')) + '\n', encoding="utf-8")
    registry = E.ROOT / 'research/byte-windows.json'
    digests = {f'{rel}/{name}': E.digest((HERE / name).read_bytes()) for name in ('bodies.bin', 'records.json')}
    registry.write_text(E.edit_registry(registry.read_text(encoding="utf-8"), digests, packet['shard']), encoding="utf-8")
    print('registered', len(rows), 'windows,', sum(w['end'] - w['start'] for w in rows), 'bytes')


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--build', type=Path, metavar='DIR')
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--callees', action='store_true')
    args = parser.parse_args()
    packet = json.loads((HERE / 'packet.json').read_text(encoding="utf-8"))
    image = E.Image(E.S.NODE.read_bytes())
    records_path, bodies_path = HERE / 'records.json', HERE / 'bodies.bin'
    if args.build:
        args.build.mkdir(parents=True)
        records, data = build(args.build.resolve(), packet, image)
        text = json.dumps(dict(target_sha256=E.S.SHA, records=records), separators=(',', ':')) + '\n'
        if args.write:
            records_path.write_text(text, encoding="utf-8")
            bodies_path.write_bytes(data)
            register(image, records, packet)
        else:
            E.require(records_path.read_text(encoding="utf-8") == text and bodies_path.read_bytes() == data, 'build differs from the stored result')
            print('build reproduces the stored result')
    records, data = json.loads(records_path.read_text(encoding="utf-8"))['records'], bodies_path.read_bytes()
    print(json.dumps(replay(image, records, data), sort_keys=True))
    print('negative controls rejected:', controls(image, records, data))
    if args.callees:
        for r in records:
            print(f'{r["start"]:#x}', r['end'] - r['start'], r['configuration'], r['symbol'])
            for name, ours, at, theirs in r['callees']:
                print('   ', name[:110], ours, '->', at, theirs)


if __name__ == '__main__':
    main()
