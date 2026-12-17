#!/usr/bin/env python3
"""RE-010. Check complete #115 global vote, validator stream and validator set wrappers."""
import argparse
import importlib.util
import json
from pathlib import Path
import shutil
import struct
import subprocess
from tempfile import TemporaryDirectory

import capstone

HERE = Path(__file__).resolve().parent
BASE = HERE.parent / 'RE-010-node115-account-wrappers'
spec = importlib.util.spec_from_file_location('account_wrappers', BASE / 'verify.py')
wrappers = importlib.util.module_from_spec(spec)
spec.loader.exec_module(wrappers)
ad = wrappers.ad
require, digest = ad.require, ad.digest
ROOTS = {
    'global_vote': (20, 0x2c1da50, 0x2bf00f0, 0x2bf00f0),
    'stream': (22, 0x2c1df30, 0x2befe20, 0x2befe20),
    'set_sign': (30, 0x2c1edc0, 0x64e6d50, 0x44d69f0),
    'set_vote': (46, 0x2c07c10, 0x64e6dd0, 0x44d7f10),
}
SHORT = {
    'status': (23, 0x2c143d0, 1496, 1481),
    'reference': (24, 0x2c04e30, 1337, 1336),
    'sub': (31, 0x2c03970, 1362, 1359),
}
SYMBOLS = {
    **wrappers.HELPERS, '4drop17h': 0x2474630,
    'clone_vote17h': 0x2936420, 'main4vote17h': 0x2bf00f0,
    '6stream17h': 0x2befe20, '_rjem_malloc': 0x64df480,
    'memcpy': 0x64df508, 'handle_alloc_error': 0x64df498,
    'clone_subtree17h': 0x246add0, 'unwrap_failed': 0x64df830,
    'boundary6signed17h': 0x64e6d50, 'boundary4vote17h': 0x64e6dd0,
}
BINDINGS = {
    0x64e6d50: 0x44d69f0, 0x64e6dd0: 0x44d7f10,
    0x64df480: 0x6355830, 0x64df498: 0x141e264, 0x64df830: 0x1680c10,
    0x64df620: 0x1680cbf, 0x64df4c0: 0x1680cab, 0x6493b30: 0x449ca9,
    0x64304c0: 0x4449e9,
}


def compile_roots(probe):
    inputs = {
        BASE / 'main.rs': '6ff318fea58a21424e1678f14d35a9e9ddb8e176e2f1dc87b7f1229427d23612',
        wrappers.HARNESS / 'ad_res_unit/src/other.rs':
            '9e4282c1b944d92c379f6529b412b8a280a90f935ca44fd28ee86eb60d027157',
        wrappers.HARNESS / 'Cargo.lock':
            '37e4d106956bca302ab7ebe8458b444565a715528607b4061182396de05e6630',
    }
    out = {}
    with TemporaryDirectory() as tmp:
        directory = Path(tmp)
        for path, expected in inputs.items():
            require(digest(path.read_bytes()) == expected, path.name)
            if path.suffix == '.rs':
                shutil.copyfile(path, directory / path.name)
        subprocess.run(['patch', '-s', '--fuzz=0', 'main.rs'], cwd=tmp, check=True,
                       input=(HERE / 'handlers.patch').read_bytes())
        shutil.copyfile(HERE / 'boundary.rs', directory / 'boundary.rs')
        deps = probe.resolve() / 'release/deps'
        rust = ['rustc', '+1.95.0', '-O', '--edition=2021', '-Coverflow-checks=yes']
        subprocess.run(rust + ['--crate-type=lib', 'boundary.rs'], cwd=tmp, check=True)
        cmd = rust + ['-Ccodegen-units=16', '-Clto=thin', '--emit=obj',
                      '-L', 'dependency=' + str(deps), '--extern', 'boundary=libboundary.rlib']
        for name in ('eq_lib', 'indexmap', 'tikv_jemallocator'):
            lib, = deps.glob('lib' + name + '-*.rlib')
            cmd += ['--extern', f'{name}={lib}']
        subprocess.run(cmd + ['main.rs'], cwd=tmp, check=True)
        for file in directory.glob('main.main.*.rcgu.o'):
            obj = file.read_bytes()
            for names, body, fields in ad.object_functions(obj):
                for key in ROOTS.keys() | SHORT.keys():
                    symbol = next((n for n in names if f'e2b_{key}17h' in n), None)
                    if symbol:
                        rel = ad.symbols(obj, symbol)
                        require(fields == [r[:3] for r in rel] and key not in out, symbol)
                        out[key] = symbol, body, rel
    require(out.keys() == ROOTS.keys() | SHORT.keys(), 'missing roots')
    return out


def audit(image, roots):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    dyn = {va: add for va, info, add in struct.iter_unpack(
        '<QQq', ad.part(image.blob, image.named['.rela.dyn'])) if info == 8}
    scope = json.loads((ad.CLOSURE / 'records.json').read_text())['router_handler_fdes']
    builds, hexes, controls = [], [], []
    for name, (arm, va, dest, writer) in ROOTS.items():
        start, end = image.exact_fde(va)
        row = scope[arm]
        require(row['index'] == arm and (start, end) ==
                (int(row['start'], 16), int(row['end'], 16)), 'scope')
        raw = ad.read(image, start, end-start)
        symbol, body, fields = roots[name]
        require(len(body) == len(raw), f'{name} extent {len(body)}')
        ops = list(md.disasm(raw, start))
        require(sum(i.size for i in ops) == len(raw), 'decode')
        rel = []
        for off, typ, addend, sym in fields:
            op, = [i for i in ops if i.address+i.size == start+off+4]
            if op.mnemonic == 'lea':
                require(typ == 2 and sym.startswith('anon.'), sym)
                if op.op_str.startswith('rdi,'):
                    require(arm in (30, 46), 'unexpected option panic site')
                    expected = 0x64304c0
                else:
                    require(op.op_str.startswith('rax,'), 'unexpected index panic site')
                    expected = 0x6493b30
            else:
                require(op.mnemonic == 'call' and typ == (9 if 'rip' in op.op_str else 4), (sym, typ))
                expected, = [v for k, v in SYMBOLS.items() if k in sym]
            address = ad.signed_target(start, raw, off)
            require(addend == -4 and address == expected, f'{sym} {address:#x}')
            binding = BINDINGS.get(expected)
            require(dyn.get(address) == binding, 'slot or data')
            rel.append(dict(offset=off, width=4, kind=typ, addend=addend, symbol=sym,
                            destination=hex(address), linked=hex(binding) if binding else None))
        require({*ad.HELPERS, dest} <= {int(r['destination'], 16) for r in rel}, name)
        require(dyn.get(dest, dest) == writer and image.exact_fde(writer)[0] == writer,
                'writer FDE')
        result = ad.compare(body, raw, rel)
        diffs = result['non_relocation_difference_offsets']
        print(f'{arm} {start:#x}..{end:#x} raw={result["raw_equal_bytes"]}/{len(body)} '
              f'fields={len(rel)} writer={writer:#x} residual={diffs}')
        require(result['relocation_qualified'] and not result['raw_equal'], name)
        require(not ad.compare(ad.mutate(body, 0), raw, rel)['relocation_qualified'], 'entry')
        controls.append(f'{arm} entry opcode')
        for r in rel:
            off = r['offset']
            changed = ad.mutate(raw, off)
            require(ad.compare(body, changed, rel)['relocation_qualified'] and
                    ad.signed_target(start, changed, off) != int(r['destination'], 16),
                    'masked operand')
            controls.append(f'{arm} operand +{off}')
        hexes.append(body.hex())
        builds.append(dict(arm=arm, name=name, symbol=symbol, start=start, end=end,
                           length=len(body), writer=hex(writer), target_sha256=digest(raw),
                           source_body_sha256=digest(body), relocations=rel, comparison=result))
    print(f'{len(controls)} mutation controls passed')
    different = []
    for key, (arm, va, size, compiled) in SHORT.items():
        symbol, body, fields = roots[key]
        start, end = image.exact_fde(va)
        row = scope[arm]
        require(row['index'] == arm and start == int(row['start'], 16) == va and
                end == int(row['end'], 16) and end-start == size, 'negative scope')
        print(f'{key} unmatched, target={size}, rebuilt={len(body)}')
        require(len(body) == compiled != size, 'negative control')
        different.append(dict(arm=arm, symbol=symbol, start=hex(va), size=size, rebuilt=body.hex(),
                              fields=fields, comparison='unequal extent, no mask or credit'))
    report = dict(sha256=ad.SHA256, builds=builds, controls=controls, unmatched=different)
    return {'records.json': json.dumps(report, indent=2) + '\n',
            'rebuilt.hex': '\n'.join(hexes) + '\n'}


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--probe', nargs=2, type=Path, required=True)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    left, right = args.probe
    require(left.resolve() != right.resolve(), 'distinct dependency builds')
    image = ad.load_image()
    roots = compile_roots(left)
    require(roots == compile_roots(right), 'rebuild drift')
    for name, data in audit(image, roots).items():
        path = HERE / name
        if args.write:
            path.write_text(data)
        require(path.read_bytes() == data.encode(), name + ' drift')
