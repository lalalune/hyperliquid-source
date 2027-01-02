"""Rebuild nine placed payload descriptions from their actual derived readers."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
BASE = ROOT / 'research/work-items/RE-005-node115-wire-high-vote-drop'
spec = importlib.util.spec_from_file_location('wire_vote_drop', BASE / 'verify.py')
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)

CASES = {
    'ScheduleCancelAction': (0x4458150, 0x53d5bd0),
    'UsdClassTransferAction': (0x445cea0, 0x5941f90),
    'SystemUsdClassTransferAction': (0x4464ad0, 0x53d5d10),
    'TwapCancelAction': (0x4684830, 0x53d5c70),
    'TwapOrderAction': (0x53d6470,),
}


def build(path):
    v.require(not (path / 'home').exists(), 'Cargo home must start empty')
    env = dict(os.environ, CARGO_HOME=str(path / 'home'),
               CARGO_TARGET_DIR=str(path / 'target'), CARGO_INCREMENTAL='0', CARGO_BUILD_JOBS='4')
    args = ['cargo', '+1.95.0', 'rustc', '--offline', '--locked', '--release',
            '--target', v.TARGET, '--', '-C', 'link-arg=-Wl,--emit-relocs']
    print(' '.join(args), flush=True)
    proc = subprocess.run(args, cwd=v.workspace(path, HERE), env=env,
                          capture_output=True, text=True)
    print(proc.stdout, proc.stderr, flush=True)
    proc.check_returncode()
    return v.Image((path / 'target' / v.TARGET / 'release' /
                    'wire-high-payload-expecting').read_bytes())


def function(image, name):
    expected = ('struct ' + name).encode()
    matches = []
    for a, s in image.symbols.items():
        if s['st_size'] != 25 or 'serde_core..de..Expected$GT$3fmt' not in s.name:
            continue
        x = image.body(a)
        if x[11:14] != b'\x48\x8d\x35' or x[18:23] != b'\xba' + struct.pack('<I', len(expected)):
            continue
        p = v.dest(x, a, 14)
        if image.at(p, len(expected), '.rodata') == expected:
            matches.append(a)
    v.require(len(matches) == 1, 'unique derived expecting: ' + name)
    return matches[0]


def fields(body, relocations, name):
    if not name:
        raise ValueError("fields requires a non-empty struct name")
    expected = ('struct ' + name).encode()
    v.require(len(body) == 25, 'complete 25-byte extent')
    v.require(len(relocations) == 1, 'one relocation')
    r = relocations[0]
    v.require((r['offset'], r['width'], r['kind']) == (14, 4, 2), 'PC32 field')
    v.require(body[:14] == bytes.fromhex('488b3e488b4608488b4018488d35'),
              'formatter dispatch and LEA instruction')
    v.require(body[18:] == b'\xba' + struct.pack('<I', len(expected)) + b'\xff\xe0',
              'literal length and indirect tail')


def vtables(image, address):
    result = []
    section = image.sections['.data.rel.ro']
    for slot, pointer in image.got.items():
        if pointer != address or not section['sh_addr'] + 24 <= slot < section['sh_addr'] + section['sh_size']:
            continue
        base = slot - 24
        header = image.at(base, 24, '.data.rel.ro')
        if header == bytes(16) + struct.pack('<Q', 1):
            v.require(all(base + o not in image.got for o in (0, 8, 16)), 'vtable header relocation')
            result.append(base)
    v.require(bool(result), 'zero-sized visitor Expected vtable')
    return sorted(result)


def prove(src, node, source, target, name):
    v.require(target >= v.FLOOR and target in CASES[name], 'owned target')
    x, y = src.body(source), node.body(target)
    relocations = src.fields(source)
    fields(x, relocations, name)
    fields(y, relocations, name)
    comparison = v.equal_code(x, y, relocations)
    r, = relocations
    a, b = v.dest(x, source, 14), v.dest(y, target, 14)
    v.require(a == r['value'] + r['addend'] + 4, 'compiled relocation destination')
    expected = ('struct ' + name).encode()
    v.require(src.at(a, len(expected), '.rodata') == expected, 'compiled literal')
    v.require(node.at(b, len(expected), '.rodata') == expected, 'target literal')
    unwind = src.unwind(source)
    v.require(unwind == node.unwind(target), 'CFI/LSDA equality')
    return dict(name=name, start=target, end=target + len(y), source_va=source,
                symbol=src.symbols[source].name, source_body_sha256=v.sha(x),
                target_body_sha256=v.sha(y), relocations=relocations, comparison=comparison,
                unwind=unwind, literal=dict(compiled=a, target=b, text=expected.decode()),
                vtables=dict(compiled=vtables(src, source), target=vtables(node, target)))


def controls(src, node, row):
    rejected = []
    source, target, name = row['source_va'], row['start'], row['name']
    for image, label, base in ((src, 'compiled', source), (node, 'target', target)):
        original = image.at
        for address, what in ((base, 'opcode'), (base + 10, 'method slot'),
                              (base + 14, 'PC32 destination'), (base + 19, 'length'),
                              (row['literal'][label], 'same-length literal')):
            def changed(p, n, section):
                raw = original(p, n, section)
                if p <= address < p + n:
                    i = address - p
                    return raw[:i] + bytes([raw[i] ^ 1]) + raw[i + 1:]
                return raw
            image.at = changed
            try:
                prove(src, node, source, target, name)
            except ValueError:
                rejected.append([label, what])
            else:
                raise ValueError('accepted mutation: ' + label + ' ' + what)
            finally:
                image.at = original
    return rejected


def replay(path, node):
    src = build(path)
    rows, bodies = [], bytearray()
    for name, targets in CASES.items():
        source = function(src, name)
        offset = len(bodies)
        bodies.extend(src.body(source))
        for target in targets:
            row = prove(src, node, source, target, name)
            row['source_offset'] = offset
            row['controls'] = controls(src, node, row)
            rows.append(row)
            print(hex(target), name, row['comparison'], 'rejected', row['controls'], flush=True)
    wrong = function(src, 'TwapOtherAction')
    correct = function(src, 'TwapOrderAction')
    wrong_stats = v.equal_code(src.body(wrong), node.body(0x53d6470), src.fields(wrong))
    v.require(wrong_stats['relocation_qualified'], 'negative same-length body')
    try:
        prove(src, node, wrong, 0x53d6470, 'TwapOrderAction')
    except ValueError as exc:
        v.require(str(exc) == 'compiled literal', 'wrong-name rejection')
    else:
        raise ValueError('accepted renamed derived visitor')
    print('rejected independently compiled TwapOtherAction despite equal non-relocation code', flush=True)
    negative = dict(symbol=src.symbols[wrong].name, body=src.body(wrong).hex(),
                    source_va=wrong, relocations=src.fields(wrong), comparison=wrong_stats,
                    correct_source_va=correct, literal='struct TwapOtherAction')
    return bytes(bodies), dict(work_item=HERE.name, target_sha256=v.SHA, records=rows,
                              wrong_name=negative)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    version = subprocess.check_output(['rustc', '+1.95.0', '-V'], text=True).strip()
    v.require(version == 'rustc 1.95.0 (59807616e 2026-04-14)', 'compiler')
    v.require('registry+' not in (HERE / 'Cargo.lock').read_text(), 'offline lockfile')
    data = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
    v.require(v.sha(data) == v.SHA, 'target digest')
    print(HERE.name, v.SHA, version, flush=True)
    node = v.Image(data, True)
    (ROOT / 'work').mkdir(exist_ok=True)
    results = []
    for i in (1, 2):
        with tempfile.TemporaryDirectory(dir=ROOT / 'work') as d:
            print('independent empty-home build', i, flush=True)
            results.append(replay(Path(d), node))
    v.require(results[0] == results[1], 'two-build byte and record drift')
    body, doc = results[0]
    source_paths = [HERE / 'Cargo.toml', HERE / 'Cargo.lock', HERE / 'src/main.rs',
                    BASE / 'verify.py', ROOT / 'tools/byte_progress.py', ROOT / 'tools/fde_extents.py']
    source_paths += sorted((ROOT / 'src/node115-alt-trading-action-deserialize').rglob('*.rs'))
    doc['source_inputs'] = {str(p.relative_to(ROOT)): v.sha(p.read_bytes()) for p in source_paths}
    for name, payload in [('bodies.bin', body), ('records.json', (json.dumps(doc, indent=1) + '\n').encode())]:
        path = HERE / name
        if args.write:
            path.write_bytes(payload)
        v.require(path.read_bytes() == payload, 'evidence drift: ' + name)
        print(name, v.sha(payload), flush=True)
    print('PASS nine complete FDEs; five unmodified compiled bodies; two independent builds', flush=True)


if __name__ == '__main__':
    main()
