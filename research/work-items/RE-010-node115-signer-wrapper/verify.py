#!/usr/bin/env python3
"""RE-010. Compare the complete node #115 CSigner wrapper."""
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
PREVIOUS = HERE.parent / 'RE-010-node115-validator-dispatch'
spec = importlib.util.spec_from_file_location('validator', PREVIOUS / 'verify.py')
validator = importlib.util.module_from_spec(spec)
spec.loader.exec_module(validator)
ad = validator.ad
require, digest = ad.require, ad.digest
START, END = 0x2c172e0, 0x2c17816
MEMBER, WRITER = 0x3c3b2b0, 0x3c3c260
SLOTS = {0x64dfb50: 'memcmp', 0x64df620: 0x1680cbf, 0x64df4c0: 0x1680cab,
         0x6493b30: 0x449ca9, 0x64e7738: MEMBER, 0x64e7740: WRITER}
SYMBOLS = {**validator.SYMBOLS, 'boundary6member17h': 0x64e7738,
           'boundary4jail17h': 0x64e7740}
FLAGS = ['-Cllvm-args=--machine-sink-split-probability-threshold=100',
         '-Ccodegen-units=16', '-Clto=thin', '--emit=obj']


def compile_signer(probe):
    harness = validator.wrappers.HARNESS
    other = harness / 'ad_res_unit/src/other.rs'
    require(digest(other.read_bytes()) ==
            '9e4282c1b944d92c379f6529b412b8a280a90f935ca44fd28ee86eb60d027157', 'other.rs')
    require(digest((harness / 'Cargo.lock').read_bytes()) ==
            '37e4d106956bca302ab7ebe8458b444565a715528607b4061182396de05e6630', 'Cargo.lock')
    with TemporaryDirectory() as tmp:
        directory = Path(tmp)
        shutil.copyfile(other, directory / 'other.rs')
        source = directory / 'main.rs'
        base = validator.BASE / 'main.rs'
        shutil.copyfile(base, source)
        for patch, expected in (
            (PREVIOUS / 'handlers.patch', '8e9caa0de72a45ca18ff4aaa2e1509ff162d9ca235948b69a9f9c38b249c36a1'),
            (HERE / 'signer.patch', 'ff3c3fab9f7699f4e429a460aa4862c8770227cfc35ae23c3f95f3c2ae63ef38'),
        ):
            subprocess.run(['patch', '-s', '--fuzz=0', 'main.rs'], cwd=tmp, check=True,
                           input=patch.read_bytes())
            require(digest(source.read_bytes()) == expected, 'source after ' + patch.name)
        shutil.copyfile(PREVIOUS / 'boundary.rs', directory / 'boundary.rs')
        deps = probe.resolve() / 'release/deps'
        rust = ['rustc', '+1.95.0', '-O', '--edition=2021', '-Coverflow-checks=yes']
        subprocess.run(rust + ['--crate-type=lib', 'boundary.rs'], cwd=tmp, check=True)
        cmd = rust + FLAGS + ['-L', 'dependency=' + str(deps), '--extern', 'boundary=libboundary.rlib']
        for name in ('eq_lib', 'indexmap', 'tikv_jemallocator'):
            lib, = deps.glob('lib' + name + '-*.rlib')
            cmd += ['--extern', f'{name}={lib}']
        subprocess.run(cmd + ['main.rs'], cwd=tmp, check=True)
        found = []
        for file in directory.glob('main.main.*.rcgu.o'):
            obj = file.read_bytes()
            for names, body, fields in ad.object_functions(obj):
                symbol = next((n for n in names if 'e2b_jail17h' in n), None)
                if symbol:
                    rel = ad.symbols(obj, symbol)
                    require(fields == [r[:3] for r in rel], symbol)
                    found.append((symbol, body, rel))
        result, = found
        return result


def builds(left, right):
    require(left.resolve() != right.resolve(), 'distinct build directories')
    for name, expected in {
        'verify.py': '6fee243f5a04da2ea6eb87da31f5ebde67bf61b485aa5026619c9d5509ec6b38',
        'boundary.rs': 'e4b179b83972f431eb6d3c9d4b3f81f438271c7c685605426d99c86800ab8e15',
        'handlers.patch': '77a3d221ed27fa9fb345e3edb384e60d2d726d6a0710c7e19811ecc8546f0eb1',
    }.items():
        require(digest((PREVIOUS / name).read_bytes()) == expected, name)
    first = compile_signer(left)
    require(first == compile_signer(right), 'probe disagreement')
    return first


def audit(image, result):
    symbol, body, fields = result
    row = json.loads((ad.CLOSURE / 'records.json').read_bytes())['router_handler_fdes'][60]
    require(row['index'] == 60 and row['tag'] == '0xc2' and
            (int(row['start'], 16), int(row['end'], 16)) == image.exact_fde(START) == (START, END),
            'closure')
    require(ad.read(image, 0x609f00 + 60*4, 4) == struct.pack('<i', 0x2bdabee - 0x609f00)
            and ad.read(image, 0x2bdabfe, 5) == b'\xe8' + struct.pack('<i', START - 0x2bdac03),
            'central entry')
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    raw = ad.read(image, START, END-START)
    ops = list(md.disasm(raw, START))
    require(sum(i.size for i in ops) == len(body) == len(raw) == 1334, 'full extent')
    strings = ad.part(image.blob, image.named['.dynstr'])
    syms = list(struct.iter_unpack('<IBBHQQ', ad.part(image.blob, image.named['.dynsym'])))
    dyn = {}
    for va, info, add in struct.iter_unpack('<QQq', ad.part(image.blob, image.named['.rela.dyn'])):
        if va in SLOTS:
            dyn[va] = add if info == 8 else ad.string(strings, syms[info >> 32][0])
    require(dyn == SLOTS, 'linked slots')
    rel = []
    for off, typ, addend, sym in fields:
        op, = [i for i in ops if i.address + i.size == START + off + 4]
        if op.mnemonic == 'lea':
            require(typ == 2 and sym.startswith('anon.') and op.address == 0x2c177e2, sym)
            expected = 0x6493b30
        else:
            require(op.mnemonic == 'call', sym)
            require(typ == (9 if 'rip' in op.op_str else 4), (sym, typ))
            expected, = [v for k, v in SYMBOLS.items() if k in sym]
        address = ad.signed_target(START, raw, off)
        require(addend == -4 and address == expected, f'{sym} {address:#x}')
        binding = dyn.get(address)
        rel.append(dict(offset=off, width=4, kind=typ, addend=addend, symbol=sym,
                        destination=hex(address), linked=hex(binding) if isinstance(binding, int) else binding))
    require({*ad.HELPERS, *SLOTS} <= {int(r['destination'], 16) for r in rel}, 'targets')
    calls = {}
    for dest in (WRITER, MEMBER):
        left, right = image.exact_fde(dest)
        buf = ad.read(image, left, right-left)
        require(sum(i.size for i in md.disasm(buf, left)) == len(buf), 'callee extent')
        calls[hex(dest)] = dict(end=hex(right), sha256=digest(buf))
    require(len(rel) == 15, 'relocation count')
    summary = ad.compare(body, raw, rel)
    require(summary['relocation_qualified'] and not summary['raw_equal'], 'residual differences')
    controls = []
    for r in rel:
        off = r['offset']
        mutated = ad.mutate(raw, off)
        require(ad.compare(body, mutated, rel)['relocation_qualified'] and
                ad.signed_target(START, mutated, off) != int(r['destination'], 16), 'operand')
        controls.append(f'operand +{off}')
    for va in (START, 0x2c175df, 0x2c175e6, 0x2c175f8, 0x2c17604,
               0x2c17624, 0x2c1762c, 0x2c17632, 0x2c17641, 0x2c1764e, 0x2c17656,
               0x2c17661, 0x2c17667, 0x2c1766e, 0x2c17674, 0x2c17770, 0x2c17776,
               0x2c177cc, 0x2c177ce, 0x2c17810):
        require(not ad.compare(ad.mutate(body, va-START), raw, rel)['relocation_qualified'], hex(va))
        controls.append(f'opcode {va:#x}')
    build = dict(arm=60, name='csigner', symbol=symbol, start=START, end=END,
                 length=len(body), writer=hex(WRITER), target_sha256=digest(raw),
                 source_body_sha256=digest(body), relocations=rel, comparison=summary)
    print(f'60 {START:#x}..{END:#x} raw={summary["raw_equal_bytes"]}/{len(body)} '
          f'fields={len(rel)} writer={WRITER:#x} residual={summary["non_relocation_difference_offsets"]}')
    print(f'{len(controls)} mutation controls passed')
    report = dict(sha256=ad.SHA256, builds=[build], controls=controls, callees=calls,
                  flags=FLAGS, capstone=capstone.__version__,
                  rustc=subprocess.check_output(['rustc', '+1.95.0', '-Vv'], text=True).splitlines())
    return {'records.json': json.dumps(report, indent=2, sort_keys=True) + '\n', 'rebuilt.hex': body.hex() + '\n'}


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--probe', nargs=2, type=Path, required=True)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    for name, data in audit(ad.load_image(), builds(*args.probe)).items():
        path = HERE / name
        if args.write:
            path.write_text(data)
        require(path.read_bytes() == data.encode(), name)
