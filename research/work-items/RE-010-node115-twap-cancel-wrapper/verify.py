#!/usr/bin/env python3
"""RE-010. Compare the central TwapCancel FDE against a Rust call-site rebuild."""
import argparse
import importlib.util
import json
from pathlib import Path
import struct
import subprocess
from tempfile import TemporaryDirectory

import capstone

HERE = Path(__file__).resolve().parent
PREVIOUS = HERE.parent / 'RE-010-node115-single-order-handlers'
spec = importlib.util.spec_from_file_location('single', PREVIOUS / 'verify.py')
single = importlib.util.module_from_spec(spec)
spec.loader.exec_module(single)
d, require = single.d, single.require
START, END = 0x2c0a610, 0x2c0ab47
NAME = 'ad_val_ref'
FLAGS = ['-Cllvm-args=--tail-dup-size=1', '-Cllvm-args=--tail-merge-size=1']


def compile_caller(probe, baseline=False):
    deps = probe.resolve() / 'release/deps'
    with TemporaryDirectory() as tmp:
        path = Path(tmp)
        for name, blob in single.inputs().items():
            (path / name).write_bytes(blob)
        if not baseline:
            subprocess.run(['patch', '-s', '--fuzz=0', 'main.rs'], cwd=tmp, check=True,
                           input=(HERE / 'caller.patch').read_bytes())
            require(d.digest((path / 'main.rs').read_bytes()) ==
                    '6c299e5e4e15c108001be747374cbed913b0f4e3d79e0fb67ee84efbd4a087a5', 'caller')
        rust = ['rustc', '+1.95.0']
        subprocess.run(rust + single.RESOLVER_ARGS, cwd=tmp, check=True)
        args = rust + single.FLAGS + ['-L', 'dependency=' + str(deps)]
        for name in ('eq_lib', 'indexmap', 'tikv_jemallocator'):
            lib, = deps.glob('lib' + name + '-*.rlib')
            args += ['--extern', f'{name}={lib}']
        args += ['--extern', 'resolver=libresolver.rlib', '--crate-name', NAME, 'main.rs']
        subprocess.run(args if baseline else args + FLAGS, cwd=tmp, check=True)
        found = []
        for file in path.glob('ad_val_ref.ad_val_ref.*.rcgu.o'):
            obj = d.Object(file.read_bytes())
            for symbol, idx, value, size in obj.functions:
                if not symbol.startswith('_ZN10ad_val_ref8route_3517h'):
                    continue
                section = obj.sections[idx]['name']
                body = obj.data[section]
                require(section == '.text.' + symbol and not value and size == len(body), 'extent')
                rel = [dict(offset=off, width=4, kind=kind, addend=addend, symbol=label)
                       for off, kind, label, addend in obj.relocations(section)]
                found.append((symbol, body, rel))
        result, = found
        return result


def builds(left, right):
    require(left.resolve() != right.resolve(), 'distinct probe builds')
    for name, expected in {
        'records.json': 'a7c4a523fe9c9f673580928740d36cd068f53add16f3ab0afe9f9fec35ab7c81',
        'verify.py': 'a2b9031ef25bf0898b980b1cf32105faed0f3f9c953857dade04639ad16fd9cc',
        'rebuilt.hex': 'f81fa316c747e80f68530a4f50abc315aca8f959a9c51f9add783d30e9498361',
    }.items():
        require(d.digest((PREVIOUS / name).read_bytes()) == expected, name)
    prior = json.loads((PREVIOUS / 'records.json').read_bytes())
    require(prior['target_sha256'] == d.SHA, 'prior target')
    for name, blob in single.inputs().items():
        require(d.digest(blob) == prior['source_sha256'][name], name)
    for name, sha in prior['harness_sha256'].items():
        require(d.digest((single.BASE / name).read_bytes()) == sha, name)
    row, = [r for r in prior['records'] if r['start'] == START]
    baseline = compile_caller(left, True)[1]
    pos = row['source_offset']
    previous = bytes.fromhex((PREVIOUS / 'rebuilt.hex').read_text())[pos:pos+1338]
    require(baseline == previous and len(previous) == 1338 and
            d.digest(previous) == row['source_body_sha256'], 'prior mismatch')
    result = compile_caller(left)
    require(result == compile_caller(right), 'probe disagreement')
    print('Earlier body reproduced at 1338 bytes. New builds agree.')
    return result


def audit(probes):
    image = d.read_target(d.NODE.read_bytes())
    entry = single.entries(image)
    require(entry['central', 35] == (START, 0x2bdaa2a, 'twap_cancel'), 'caller')
    cell = image.offset(0x609f00 + 35*4)
    require(struct.unpack_from('<i', image.blob, cell)[0] + 0x609f00 == 0x2bdaa19, 'table')
    sites = single.check_sites(image, entry)
    relative = image.relative()
    bindings = single.slots(image, relative)
    require(relative.get(0x6493b30) == 0x449ca9, 'panic data')
    bindings['0x6493b30'] = '0x449ca9'
    require(image.exact_fde(START) == (START, END), 'FDE')
    target = single.function(image, START)
    symbol, body, fields = builds(*probes)
    require(len(body) == len(target) == 1335, 'complete section')
    linked = single.operands(target, START)
    source = single.operands(body, 0)
    require(len(linked) == len(source) == len(fields) == 14, 'operand count')
    expected = single.expected(NAME, 'central', 35)
    for field, (marker, kind, dest) in zip(fields, expected, strict=True):
        pos = field['offset']
        require(marker in field['symbol'] and field['kind'] == kind and
                field['addend'] == -4 and body[pos:pos+4] == bytes(4), 'ELF field')
        require(linked[pos] == (kind, dest) and source[pos][0] == kind, 'linked operand')
        field.update(destination=hex(dest), linked=bindings.get(hex(dest)))
    comparison = d.compare(body, target, fields)
    require(comparison['relocation_qualified'] and not comparison['raw_equal'], 'comparison')
    masked = {p for r in fields for p in range(r['offset'], r['offset'] + 4)}
    for pos in range(len(body)):
        changed = bytearray(target)
        changed[pos] ^= 1
        require(d.compare(body, changed, fields)['relocation_qualified'] == (pos in masked),
                f'mask at {pos}')
        if pos in masked:
            require(single.operands(bytes(changed), START) != linked, 'changed operand')
    print(f'{d.SHA} {START:#x}..{END:#x} raw={comparison["raw_equal_bytes"]}/1335 '
          f'fields={len(fields)} residual={comparison["non_relocation_difference_offsets"]}')
    print(len(body), 'mutation checks including', len(masked), 'operand bytes')
    record = dict(arm=35, name='twap-cancel', start=START, end=END, length=len(body),
                  symbol=symbol, source_body_sha256=d.digest(body), target_sha256=d.digest(target),
                  relocations=fields, comparison=comparison)
    report = dict(sha256=d.SHA, builds=[record], bindings=bindings, sites=sites,
                  flags=single.FLAGS + FLAGS, controls=len(body), capstone=capstone.__version__,
                  rustc=subprocess.check_output(['rustc', '+1.95.0', '-Vv'], text=True).splitlines())
    return {'records.json': json.dumps(report, indent=2, sort_keys=True) + '\n', 'rebuilt.hex': body.hex() + '\n'}


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--probe', type=Path, nargs=2, required=True)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    for name, value in audit(args.probe).items():
        path = HERE / name
        if args.write:
            path.write_text(value)
        require(path.read_bytes() == value.encode(), name)
