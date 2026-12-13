#!/usr/bin/env python3
"""RE-010. Check complete #115 RegisterReferrer, SetReferrer and SetDisplayName wrappers."""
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
    'register': (15, 0x2c0d190, 0x64e6a38, 0x3c193d0),
    'name': (19, 0x2c08600, 0x2c76380, 0x2c76380),
    'referrer': (26, 0x2c1b320, 0x64e50b0, 0x3c17590),
}
SYMBOLS = {
    **wrappers.HELPERS, '4drop17h': 0x2474630,
    '8register17h': 0x64e6a38, '8referrer17h': 0x64e50b0, '7display17h': 0x2c76380,
    '_rjem_malloc': 0x64df480, 'memcpy': 0x64df508, '12handle_error': 0x64df498,
}
BINDINGS = {
    0x64e6a38: 0x3c193d0, 0x64e50b0: 0x3c17590,
    0x64df480: 0x6355830, 0x64df498: 0x141e264,
    0x64df620: 0x1680cbf, 0x64df4c0: 0x1680cab, 0x6493b30: 0x449ca9,
}


def compile_roots(probe, earlier=False):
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
        for patch in ['handlers.patch'] + (['earlier.patch'] if earlier else []):
            subprocess.run(['patch', '-s', '--fuzz=0', 'main.rs'], cwd=tmp, check=True,
                           input=(HERE / patch).read_bytes())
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
                for key in ROOTS:
                    symbol = next((n for n in names if f'e2b_{key}17h' in n), None)
                    if symbol:
                        rel = ad.symbols(obj, symbol)
                        require(fields == [r[:3] for r in rel] and key not in out, symbol)
                        out[key] = symbol, body, rel
    require(out.keys() == ROOTS.keys(), 'missing roots')
    return out


def audit(image, roots, earlier=False):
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
                expected = 0x6493b30
            else:
                require(op.mnemonic == 'call' and typ == (9 if 'rip' in op.op_str else 4), sym)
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
        if earlier and arm == 26:
            require([(body[i], raw[i]) for i in diffs] == [(100, 101), (0x86, 0x82)],
                    'earlier unsigned condition')
        else:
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
    report = dict(sha256=ad.SHA256, builds=builds, controls=controls)
    return {('earlier.json' if earlier else 'records.json'): json.dumps(report, indent=2) + '\n',
            ('earlier.hex' if earlier else 'rebuilt.hex'): '\n'.join(hexes) + '\n'}


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--probe', nargs=2, type=Path, required=True)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    left, right = args.probe
    require(left.resolve() != right.resolve(), 'distinct dependency builds')
    image = ad.load_image()
    for earlier in (True, False):
        print('Separate word copies' if earlier else 'Typed timestamp, two clean builds')
        roots = compile_roots(left, earlier)
        if not earlier:
            require(roots == compile_roots(right), 'rebuild drift')
        for name, data in audit(image, roots, earlier).items():
            path = HERE / name
            if args.write:
                path.write_text(data)
            require(path.read_bytes() == data.encode(), name + ' drift')
