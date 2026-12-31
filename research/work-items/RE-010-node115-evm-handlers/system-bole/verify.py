#!/usr/bin/env python3
"""RE-010 · Reproduce both the previous and complete arm 56 builds for node #115."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
OLD = HERE.parent
spec = importlib.util.spec_from_file_location('evm', OLD / 'verify.py')
evm = importlib.util.module_from_spec(spec)
spec.loader.exec_module(evm)
d, require = evm.d, evm.require


def inputs():
    old = evm.inputs()
    with tempfile.TemporaryDirectory(dir=d.ROOT/'work') as temp:
        main = Path(temp)/'main.rs'
        main.write_bytes(old['main.rs'])
        subprocess.run(['patch', '-s', '-p1', '--batch', '-F0', '-i', HERE/'guard.patch'],
                       cwd=temp, check=True)
        return {**old, 'main.rs': main.read_bytes()}


def rebuild(directories):
    require(len({p.resolve() for p in directories}) == 2, 'two isolated dependency builds')
    if not all((p/'release/deps').is_dir() for p in directories):
        for p in directories:
            env = dict(os.environ, CARGO_TARGET_DIR=str(p.resolve()))
            env.setdefault('CARGO_BUILD_JOBS', '2')
            subprocess.run(evm.CARGO, cwd=evm.BASE, env=env, check=True)
    old = evm.compile_handlers(directories[0]/'release/deps')
    new = inputs()
    # Only the Rust input changes. Keep the original compilation and ELF extraction.
    candidate = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(candidate)
    candidate.inputs = lambda: new
    a, b = [candidate.compile_handlers(p/'release/deps') for p in directories]
    for crate, _, index, root in evm.roots():
        if index == 56:
            require(a[crate, root] == b[crate, root], 'independent builds')
    return old, a, {name: d.digest(blob) for name, blob in new.items()}


def compare(body, target, rel, expected, start):
    linked = evm.operands(target, start)
    calls = evm.operands(body, 0)
    require(len(rel) == len(linked) == len(calls) == len(expected), 'field count')
    for f, (marker, kind, addr) in zip(rel, expected, strict=True):
        pos = f['offset']
        require(f['kind'] == kind and f['width'] == 4 and f['addend'] == -4
                and marker in f['symbol'] and calls[pos][0] == kind
                and body[pos:pos+4] == bytes(4), 'Rust operand')
        require(linked[pos] == (kind, addr), 'linked operand')
    summary = d.compare(body, target, rel)
    require(summary['relocation_qualified'], 'local differences')
    fields = {r['offset'] + j: r['offset'] for r in rel for j in range(4)}
    corrupted = bytearray(target)
    for pos in range(len(target)):
        corrupted[pos] ^= 1
        if pos in fields:
            at = fields[pos]
            dest = start + at + 4 + int.from_bytes(corrupted[at:at+4], 'little', signed=True)
            require(dest != linked[at][1], 'changed operand')
        else:
            require(not d.compare(body, corrupted, rel)['relocation_qualified'], 'changed code')
        corrupted[pos] ^= 1
    return summary


def main(write, directories):
    image = d.read_target(d.NODE.read_bytes())
    (d.ROOT/'work').mkdir(exist_ok=True)
    old, new, sources = rebuild(directories)
    prior = json.loads((OLD/'records.json').read_bytes())
    require(prior['target_sha256'] == d.SHA and prior['flags'] == evm.FLAGS, 'prior build')
    for name, digest in prior['harness_sha256'].items():
        require(d.digest((evm.BASE/name).read_bytes()) == digest, name)
    for name, blob in evm.inputs().items():
        require(d.digest(blob) == prior['source_sha256'][name], name)
    sites = evm.entries(image)
    print(d.SHA)
    raw, builds, bindings = bytearray(), [], {}
    for crate, family, index, root in evm.roots():
        if index != 56:
            continue
        start, switch, name = sites[family, index]
        _, end = image.exact_fde(start)
        i = image.offset(start)
        target = image.blob[i:i+end-start]
        negative, = [r for r in prior['records'] if r['index'] == 56 and r['family'] == family]
        sym, before, fields = old[crate, root]
        require(d.digest(before) == negative['source_body_sha256']
                and negative['target_body_sha256'] == d.digest(target), 'prior body')
        initial = evm.check(crate, family, index, start, before, target, fields, bindings)
        require(initial == negative['comparison'] and len(initial['non_relocation_difference_offsets']) == 13,
                'original differences')
        symbol, body, rel = new[crate, root]
        expected = evm.expected(crate, family, index)
        metrics = compare(body, target, rel, expected, start)
        require([(r['offset'], r['kind']) for r in fields] ==
                [(r['offset'], r['kind']) for r in rel], 'moved relocations')
        builds.append(dict(name=name, family=family, crate=crate, start=start, end=end,
                           switch_call=switch, target_sha256=d.digest(target), symbol=symbol,
                           source_body_sha256=d.digest(body), offset=len(raw), relocations=rel,
                           destinations=[hex(addr) for _, _, addr in expected], comparison=metrics,
                           original=initial, mutations=len(body)))
        print(f'{family} {start:#x}..{end:#x} original=13 raw={metrics["raw_equal_bytes"]}/{len(body)}',
              f'fields={len(rel)} residual=0 mutations={len(body)}')
        raw.extend(body)
    require(len(builds) == 3 and len(raw) == 1940, 'complete arm 56')
    report = dict(target_sha256=d.SHA, flags=evm.FLAGS, source_sha256=sources,
                  previous_sha256=d.digest((OLD/'records.json').read_bytes()),
                  slots=evm.slots(image), sites=evm.check_sites(image), builds=builds)
    for name, content in [('records.json', json.dumps(report, indent=2, sort_keys=True)+'\n'),
                          ('rebuilt.hex', raw.hex()+'\n')]:
        if write:
            (HERE/name).write_text(content)
        else:
            require((HERE/name).read_text() == content, name)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--probe', type=Path, nargs=2)
    args = parser.parse_args()
    default = [d.ROOT/'work'/'RE-010-node115-system-bole-wrappers'/f'probe-{n}' for n in (1, 2)]
    main(args.write, args.probe or default)
