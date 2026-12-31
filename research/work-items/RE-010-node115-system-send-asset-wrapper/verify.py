#!/usr/bin/env python3
"""RE-010. Compare the complete node #115 SystemSendAsset wrapper."""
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
PAIR = HERE.parent / 'RE-010-node115-usd-system-spot-wrappers'
ROOTS = {'system_send': (71, 0x2c0c520, 1535, 0x2bda97d, 0x2c33690, 'main8transfer17h')}
RELEASE = 0x44e0810
BASE_FLAGS = ['-Ccodegen-units=16', '-Clinker-plugin-lto', '--emit=obj']
FLAGS = ['-Cno-prepopulate-passes', '-Cpasses=function(memcpyopt),thinlto-pre-link<O3>',
         '-Cllvm-args=--likely-branch-weight=3', '-Cllvm-args=--unlikely-branch-weight=2'] + BASE_FLAGS
LINK = ['-flavor', 'gnu', '-r', '--lto-O3', '--thinlto-jobs=3', '--save-temps']
SLOTS = {0x64dfb50: 'memcmp', 0x64df620: 0x1680cbf, 0x64df4c0: 0x1680cab,
         0x6493b30: 0x449ca9}
COLLECT = 0x451e890


def lld():
    sysroot = subprocess.check_output(['rustc', '+1.95.0', '--print', 'sysroot'], text=True).strip()
    return Path(sysroot) / 'lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld'


def compile_one(probe, negative=False, defaults=False):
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
        boundary = directory / 'boundary.rs'
        shutil.copyfile(PREVIOUS / 'boundary.rs', boundary)
        patches = [
            (source, PREVIOUS / 'handlers.patch', '8e9caa0de72a45ca18ff4aaa2e1509ff162d9ca235948b69a9f9c38b249c36a1'),
            (source, PAIR / 'handlers.patch', 'ada746e7312350802256072bb9d6755aa86a93f4d81e35db7a610fd9f5ab3618'),
            (boundary, PAIR / 'boundary.patch', 'a6074c206a6f8ee14face283b84a13cbc79e1a447f33c5c6eb7bff0ac6bab3b1'),
            (source, HERE / 'handlers.patch', '783f46482917672f72c8fd0f4f4674d9bf923459e413cd369ebb327d3d407bbe'),
            (boundary, HERE / 'boundary.patch', '4ee8dd1993de70c554f345e4a8a0811adeb636cc8420d5a3f0b820994c68ec32'),
        ]
        if negative:
            patches.append((source, HERE / 'control.patch',
                            '4d6cd9de1d68537df8653d80c829428a059333e9fc18994db4e36d63c539df87'))
        for file, patch, expected in patches:
            subprocess.run(['patch', '-s', '--fuzz=0', file.name], cwd=tmp, check=True,
                           input=patch.read_bytes())
            require(digest(file.read_bytes()) == expected, 'after ' + patch.name)
        impl = (HERE.parents[2] / 'src/action-dispatch/src/transfers.rs').read_text()
        pos = impl.index('#[inline]\npub(crate) fn keys')
        keys = impl[pos:impl.index('\n}', pos)+2]
        require(keys.replace('Selection', 'AuxSet').replace('AdmissionKey', 'AuxKey') in source.read_text(),
                'shared key collector')
        deps = probe.resolve() / 'release/deps'
        rust = ['rustc', '+1.95.0', '-O', '--edition=2021', '-Coverflow-checks=yes']
        subprocess.run(rust + ['--crate-type=lib', 'boundary.rs'], cwd=tmp, check=True)
        cmd = rust + (BASE_FLAGS if defaults else FLAGS) + ['-L', 'dependency=' + str(deps), '--extern', 'boundary=libboundary.rlib']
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
    first = compile_one(left)
    require(first == compile_one(right), 'probe disagreement')
    return first, compile_one(left, negative=True), compile_one(left, defaults=True)


def audit(image, results):
    built, negatives, defaults = results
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
                   '9from_iter17h': COLLECT, 'release_error17h': RELEASE, marker: dest}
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
        require({*ad.HELPERS, *SLOTS, COLLECT, RELEASE, dest} <= {int(r['destination'], 16) for r in rel}, 'targets')
        require(sorted(r['kind'] for r in rel) == [2] + [4]*12 + [41]*4
                and sum(i.mnemonic == 'call' for i in ops) == 16, 'field counts')
        require([r['offset'] + start - 1 for r in rel if r['destination'] == hex(RELEASE)] ==
                [0x2c0c7f8, 0x2c0c83e], 'two temporary errors')
        for callee in (COLLECT, RELEASE, dest):
            left, right = image.exact_fde(callee)
            calls[hex(left)] = dict(end=hex(right), sha256=digest(ad.read(image, left, right-left)))
        _, stop = image.exact_fde(dest)
        checks = {i.address: (i.mnemonic, i.op_str) for i in
                  md.disasm(ad.read(image, dest, stop-dest), dest)}
        require([checks[pc] for pc in (0x2c336b1, 0x2c336b8, 0x2c336c3, 0x2c336cd,
                 0x2c336d0, 0x2c336de, 0x2c336e8, 0x2c336ef, 0x2c33746, 0x2c3374d)] == [
            ('cmp', 'r14, qword ptr [rsi + 0xb8]'), ('jae', '0x2c33862'),
            ('movabs', 'r8, 0xccccccccccccccb'), ('cmp', 'rbx, r8'), ('ja', '0x2c33862'),
            ('cmp', 'qword ptr [rcx], 0'), ('cmp', 'rdi, qword ptr [rsi + 0x7d0]'),
            ('jae', '0x2c3385d'), ('cmp', 'r15, qword ptr [rsi + 0x7d0]'), ('jae', '0x2c3385d')],
            'post-admission guards')
        summary = ad.compare(body, raw, rel)
        control = ad.compare(negative, raw, rel)
        require(summary['relocation_qualified'] and not summary['raw_equal'], 'residual differences')
        # 0x156 is above 0xef but below 0x160. Subtracting 0xf0
        # leaves 0x66, above 0x19. The branch then reaches the epilogue.
        release = ad.read(image, RELEASE, 0x1c0)
        flow = {i.address: (i.mnemonic, i.op_str) for i in md.disasm(release, RELEASE)}
        require([flow[pc] for pc in (0x44e0815, 0x44e0818, 0x44e081d, 0x44e084b, 0x44e0850,
                                     0x44e0852, 0x44e0857, 0x44e085a, 0x44e09cf)] == [
            ('movzx', 'eax, word ptr [rdi]'), ('cmp', 'eax, 0xef'), ('jg', '0x44e084b'),
            ('cmp', 'eax, 0x15f'), ('jg', '0x44e08a5'), ('add', 'eax, 0xffffff10'),
            ('cmp', 'eax, 0x19'), ('ja', '0x44e09ca'), ('ret', '')], 'temporary cleanup')
        residual = control['non_relocation_difference_offsets']
        old_ops = list(md.disasm(negative, start))
        require(len(residual) == 9 and [i.size for i in old_ops] == [i.size for i in ops],
                ('word control', residual))
        changed = [hex(i.address) for i, j in zip(md.disasm(body, start), old_ops) if i.bytes != j.bytes]
        require(changed == [hex(v) for v in (0x2c0c7c5, 0x2c0c7cd, 0x2c0c802, 0x2c0c80d,
                 0x2c0c81d, 0x2c0c83b, 0x2c0c843, 0x2c0c84f, 0x2c0c86d)], changed)
        _, default, unaligned = defaults[key]
        require(len(default) == 1530, 'default pipeline size')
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
                           negative_comparison=control, mutations=length, changed_instructions=changed))
        rebuilt += body
        baseline += negative
        print(f'{arm} {key} {start:#x}..{end:#x} raw={summary["raw_equal_bytes"]}/{length} '
              f'fields={len(rel)} residual={summary["non_relocation_difference_offsets"]} '
              f'negative={control["non_relocation_difference_offsets"]} mutations={length}')
    report = dict(sha256=ad.SHA256, builds=builds, callees=calls, flags=FLAGS,
                  link=LINK, default_flags=BASE_FLAGS, capstone=capstone.__version__,
                  default_build=dict(length=len(default), sha256=digest(default), relocations=unaligned),
                  linker=subprocess.check_output([lld(), '-flavor', 'gnu', '--version'], text=True).strip(),
                  rustc=subprocess.check_output(['rustc', '+1.95.0', '-Vv'], text=True).splitlines())
    return {'records.json': json.dumps(report, indent=2, sort_keys=True) + '\n', 'rebuilt.hex': rebuilt.hex() + '\n',
            'default.hex': default.hex() + '\n', 'negative.hex': baseline.hex() + '\n'}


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
