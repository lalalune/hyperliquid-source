#!/usr/bin/env python3
"""RE-010. Compare the complete node #115 UsdSend and SystemSpotSend wrappers."""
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
ROOTS = {
    'usd': (40, 0x2c17dc0, 1257, 0x2bdabd4, 0x2457b20, 'send_usd17h'),
    'sys_spot': (57, 0x2c10d70, 1308, 0x2bdaf66, 0x283ca00, 'send_sys_spot17h'),
}
BASE_FLAGS = ['-Ccodegen-units=16', '-Clinker-plugin-lto', '--emit=obj']
FLAGS = ['-Cno-prepopulate-passes', '-Cpasses=function(memcpyopt),thinlto-pre-link<O3>'] + BASE_FLAGS
LINK = ['-flavor', 'gnu', '-r', '--lto-O3', '--thinlto-jobs=3', '--save-temps']
SLOTS = {0x64dfb50: 'memcmp', 0x64df620: 0x1680cbf, 0x64df4c0: 0x1680cab,
         0x6493b30: 0x449ca9}
COLLECT = 0x451e890


def lld():
    sysroot = subprocess.check_output(['rustc', '+1.95.0', '--print', 'sysroot'], text=True).strip()
    return Path(sysroot) / 'lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld'


def compile_both(probe, negative=False):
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
            (HERE / 'handlers.patch', 'ada746e7312350802256072bb9d6755aa86a93f4d81e35db7a610fd9f5ab3618'),
        ):
            subprocess.run(['patch', '-s', '--fuzz=0', 'main.rs'], cwd=tmp, check=True,
                           input=patch.read_bytes())
            require(digest(source.read_bytes()) == expected, 'source after ' + patch.name)
        boundary = directory / 'boundary.rs'
        shutil.copyfile(PREVIOUS / 'boundary.rs', boundary)
        subprocess.run(['patch', '-s', '--fuzz=0', 'boundary.rs'], cwd=tmp, check=True,
                       input=(HERE / 'boundary.patch').read_bytes())
        require(digest(boundary.read_bytes()) ==
                'a6074c206a6f8ee14face283b84a13cbc79e1a447f33c5c6eb7bff0ac6bab3b1', 'boundary.rs')
        impl = (HERE.parents[2] / 'src/action-dispatch/src/transfers.rs').read_text()
        pos = impl.index('#[inline]\npub(crate) fn keys')
        keys = impl[pos:impl.index('\n}', pos)+2]
        require(keys.replace('Selection', 'AuxSet').replace('AdmissionKey', 'AuxKey') in source.read_text(),
                'shared key collector')
        deps = probe.resolve() / 'release/deps'
        rust = ['rustc', '+1.95.0', '-O', '--edition=2021', '-Coverflow-checks=yes']
        subprocess.run(rust + ['--crate-type=lib', 'boundary.rs'], cwd=tmp, check=True)
        cmd = rust + (BASE_FLAGS if negative else FLAGS) + ['-L', 'dependency=' + str(deps), '--extern', 'boundary=libboundary.rlib']
        for name in ('eq_lib', 'indexmap', 'tikv_jemallocator'):
            lib, = deps.glob('lib' + name + '-*.rlib')
            cmd += ['--extern', f'{name}={lib}']
        subprocess.run(cmd + ['main.rs'], cwd=tmp, check=True)
        inputs = sorted(directory.glob('main.main.*.rcgu.o'))
        require(len(inputs) == 16, 'codegen units')
        subprocess.run([lld(), *LINK, *inputs, '-o', 'full.o'], cwd=tmp, check=True)
        found = {}
        for file in directory.glob('full.o.lto.main.main.*.rcgu.o'):
            obj = file.read_bytes()
            for names, body, fields in ad.object_functions(obj):
                for key in ROOTS:
                    symbol = next((n for n in names if 'e2b_' + key + '17h' in n), None)
                    if symbol:
                        rel = ad.symbols(obj, symbol)
                        require(key not in found and fields == [r[:3] for r in rel], symbol)
                        found[key] = (symbol, body, rel)
        require(found.keys() == ROOTS.keys(), 'wrapper set')
        return found


def builds(left, right):
    require(left.resolve() != right.resolve(), 'distinct build directories')
    for name, expected in {
        'verify.py': '6fee243f5a04da2ea6eb87da31f5ebde67bf61b485aa5026619c9d5509ec6b38',
        'boundary.rs': 'e4b179b83972f431eb6d3c9d4b3f81f438271c7c685605426d99c86800ab8e15',
        'handlers.patch': '77a3d221ed27fa9fb345e3edb384e60d2d726d6a0710c7e19811ecc8546f0eb1',
    }.items():
        require(digest((PREVIOUS / name).read_bytes()) == expected, name)
    first = compile_both(left)
    require(first == compile_both(right), 'probe disagreement')
    return first, compile_both(left, negative=True)


def audit(image, results):
    built, negatives = results
    rows = json.loads((ad.CLOSURE / 'records.json').read_bytes())['router_handler_fdes']
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    strings = ad.part(image.blob, image.named['.dynstr'])
    syms = list(struct.iter_unpack('<IBBHQQ', ad.part(image.blob, image.named['.dynsym'])))
    dyn = {}
    for va, info, add in struct.iter_unpack('<QQq', ad.part(image.blob, image.named['.rela.dyn'])):
        if va in SLOTS:
            dyn[va] = add if info == 8 else ad.string(strings, syms[info >> 32][0])
    require(dyn == SLOTS, 'linked slots')
    builds, calls = [], {}
    rebuilt, baseline = b'', b''
    for key, (arm, start, length, entry, dest, marker) in ROOTS.items():
        row = rows[arm]
        end = start + length
        require(row['index'] == arm and row['tag'] == hex(0x86 + arm)
                and row['arg_shape'] == 'tag_pointer_plus_8'
                and (int(row['start'], 16), int(row['end'], 16))
                == image.exact_fde(start) == (start, end), 'closure')
        require(ad.read(image, 0x609f00 + arm*4, 4) == struct.pack('<i', entry - 0x609f00)
                and ad.read(image, entry, 4) == b'\x49\x83\xc7\x08'
                and ad.read(image, entry+16, 5) == b'\xe8' + struct.pack('<i', start - entry - 21),
                'central entry')
        symbol, body, fields = built[key]
        _, negative, previous = negatives[key]
        require([r[:3] for r in fields] == [r[:3] for r in previous], 'control fields')
        raw = ad.read(image, start, length)
        ops = list(md.disasm(raw, start))
        require(sum(i.size for i in ops) == len(body) == len(negative) == length
                and [i.size for i in ops] == [i.size for i in md.disasm(body, start)], 'full extent')
        symbols = {**validator.wrappers.HELPERS, '4drop17h': 0x2474630,
                   '9from_iter17h': COLLECT, marker: dest}
        rel = []
        for off, typ, addend, sym in fields:
            op, = [i for i in ops if i.address + i.size == start + off + 4]
            if op.mnemonic == 'lea':
                require(typ == 2 and sym.startswith('anon.') and 'rip' in op.op_str, sym)
                expected = 0x6493b30
            else:
                require(op.mnemonic == 'call', sym)
                require(typ == (41 if 'rip' in op.op_str else 4), (sym, typ))
                expected, = [v for k, v in symbols.items() if k in sym]
            address = ad.signed_target(start, raw, off)
            require(addend == -4 and address == expected, f'{sym} {address:#x}')
            binding = dyn.get(address)
            rel.append(dict(offset=off, width=4, kind=typ, addend=addend, symbol=sym,
                            destination=hex(address), linked=hex(binding) if isinstance(binding, int) else binding))
        require({*ad.HELPERS, *SLOTS, COLLECT, dest} <= {int(r['destination'], 16) for r in rel}, 'targets')
        require(sorted(r['kind'] for r in rel) == [2] + [4]*10 + [41]*4
                and sum(i.mnemonic == 'call' for i in ops) == 14, 'field counts')
        for callee in (COLLECT, dest):
            left, right = image.exact_fde(callee)
            calls[hex(left)] = dict(end=hex(right), sha256=digest(ad.read(image, left, right-left)))
        summary = ad.compare(body, raw, rel)
        control = ad.compare(negative, raw, rel)
        require(summary['relocation_qualified'] and not summary['raw_equal'], 'residual differences')
        span = 0x2c1802b if arm == 40 else 0x2c11016
        residual = control['non_relocation_difference_offsets']
        off = span - start
        stop = (0x2c18066 if arm == 40 else 0x2c11047) - start
        region = [i for i in ops if span <= i.address < start + stop]
        require(region[0].mnemonic == 'lea' and region[0].op_str.startswith('rdi, ')
                and all(i.mnemonic == 'mov' for i in region[1:]), 'iterator setup')
        require(len(residual) == (56 if arm == 40 else 41) and off <= min(residual)
                and max(residual) < stop and negative[off:stop] ==
                b''.join(i.bytes for i in region[1:] + region[:1]), ('negative', arm, len(residual)))
        mask = {r['offset'] + i: r for r in rel for i in range(4)}
        for pos in range(length):
            altered = ad.mutate(raw, pos)
            require(ad.compare(body, altered, rel)['relocation_qualified'] == (pos in mask), pos)
            if pos in mask:
                field = mask[pos]
                require(hex(ad.signed_target(start, altered, field['offset'])) != field['destination'], pos)
        builds.append(dict(arm=arm, name=key, symbol=symbol, start=start, end=end, length=length,
                           source_offset=len(rebuilt), target_sha256=digest(raw), source_body_sha256=digest(body),
                           relocations=rel, comparison=summary, negative_sha256=digest(negative),
                           negative_comparison=control, mutations=length))
        rebuilt += body
        baseline += negative
        print(f'{arm} {key} {start:#x}..{end:#x} raw={summary["raw_equal_bytes"]}/{length} '
              f'fields={len(rel)} residual={summary["non_relocation_difference_offsets"]} '
              f'negative={control["non_relocation_difference_offsets"]} mutations={length}')
    report = dict(sha256=ad.SHA256, builds=builds, callees=calls, flags=FLAGS,
                  link=LINK, negative_flags=BASE_FLAGS, capstone=capstone.__version__,
                  linker=subprocess.check_output([lld(), '-flavor', 'gnu', '--version'], text=True).strip(),
                  rustc=subprocess.check_output(['rustc', '+1.95.0', '-Vv'], text=True).splitlines())
    return {'records.json': json.dumps(report, indent=2, sort_keys=True) + '\n', 'rebuilt.hex': rebuilt.hex() + '\n',
            'negative.hex': baseline.hex() + '\n'}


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
