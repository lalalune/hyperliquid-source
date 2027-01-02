#!/usr/bin/env python3
"""RE-010. Rebuild arm 61 with the unchanged account-wrapper sources."""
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
PREVIOUS = HERE.parent / 'RE-010-node115-account-wrappers'
spec = importlib.util.spec_from_file_location('account', PREVIOUS / 'verify.py')
account = importlib.util.module_from_spec(spec)
spec.loader.exec_module(account)
ad = account.ad
require, digest, read = ad.require, ad.digest, ad.read
START, END = 0x2c16460, 0x2c168db
FLAGS = ['-O', '--edition=2021', '-Coverflow-checks=yes', '-Ccodegen-units=16',
         '-Clto=thin', '-Cpasses=function(codegenprepare)', '--emit=obj']
HASHES = {
    'main.rs': '6ff318fea58a21424e1678f14d35a9e9ddb8e176e2f1dc87b7f1229427d23612',
    'records.json': 'b5ca1339de813a948bcff2b3ed7b117038a5e650ff5387b6925bb7119b01bd16',
    'rebuilt.hex': 'fb46bbb576d5a34ff4d47181dce25ffbeff9cd56121f80ab529a9a74dfb3702d',
    'verify.py': '98668ccac8b05e253ea775ecfe53d42ab57265ac07943d97364b28911fc687cf',
}


def build(probe):
    deps = probe.resolve() / 'release/deps'
    with TemporaryDirectory() as tmp:
        shutil.copyfile(PREVIOUS / 'main.rs', Path(tmp) / 'main.rs')
        shutil.copyfile(account.HARNESS / 'ad_res_unit/src/other.rs', Path(tmp) / 'other.rs')
        args = ['rustc', '+1.95.0', *FLAGS, '-L', 'dependency=' + str(deps)]
        for name in ('eq_lib', 'indexmap', 'tikv_jemallocator'):
            lib, = sorted(deps.glob('lib' + name + '-*.rlib'))
            args += ['--extern', f'{name}={lib}']
        subprocess.run(args + ['main.rs'], cwd=tmp, check=True)
        roots = []
        for path in sorted(Path(tmp).glob('main.main.*.rcgu.o')):
            obj = path.read_bytes()
            for names, body, fields in ad.object_functions(obj):
                for symbol in names:
                    if 'e2b_withdraw17h' in symbol:
                        rel = ad.symbols(obj, symbol)
                        require(fields == [x[:3] for x in rel], 'section')
                        roots.append((symbol, body, rel))
        root, = roots
        return root


def instructions(raw, start):
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    ops = list(decoder.disasm(raw, start))
    require(sum(o.size for o in ops) == len(raw), 'incomplete decode')
    return {i.address: i for i in ops}


def audit(left, right):
    require(left.resolve() != right.resolve(), 'distinct dependency builds')
    for name, sha in HASHES.items():
        require(digest((PREVIOUS / name).read_bytes()) == sha, name)
    image = ad.load_image()
    table = 0x609f00
    arm = table + struct.unpack('<i', read(image, table+61*4, 4))[0]
    require(arm == 0x2bdad9d and image.fde(arm)[0] == 0x2bda7c0, 'arm')
    require(read(image, arm, 4) == b'\x49\x8b\x4f\x28', 'amount')
    call = 0x2bdadaa
    require(read(image, call, 5) == b'\xe8'+struct.pack('<i', START-call-5), 'call')
    require(image.exact_fde(START) == (START, END), 'extent')
    target = read(image, START, END-START)
    ops = instructions(target, START)
    old = json.loads((PREVIOUS / 'records.json').read_bytes())
    require(old['sha256'] == ad.SHA256, 'target')
    previous, = [r for r in old['builds'] if r['arm'] == 61]
    with TemporaryDirectory() as tmp:
        # Also checks the shared Cargo.lock and other.rs digests.
        baseline = account.build(Path(tmp), left)['withdraw']
    i = previous['source_offset']
    saved = bytes.fromhex((PREVIOUS / 'rebuilt.hex').read_text())[i:i+len(target)]
    require(saved == baseline[1] and digest(saved) == previous['source_body_sha256'], 'baseline')
    prior = ad.compare(saved, target, previous['relocations'])
    require(prior == previous['comparison'] and len(prior['non_relocation_difference_offsets']) == 14,
            'prior residuals')
    print(f'RE-010 node #115 {ad.SHA256}')
    print('Reproduced baseline residuals', prior['non_relocation_difference_offsets'])
    symbol, body, relocations = build(left)
    require((symbol, body, relocations) == build(right), 'rebuild drift')
    require(len(body) == len(target) == 1147, 'section size')
    source_ops = instructions(body, START)
    require(ops.keys() == source_ops.keys(), 'instruction boundaries')
    rel = []
    markers = ['alias_override', '4hash17h', 'get_index_of', 'memcmp', 'memcmp', 'check117h',
               'check217h', '8withdraw17h', 'dying_next', 'anon.', 'panic_bounds_check',
               '4drop17h', '_Unwind_Resume', 'panic_in_cleanup']
    strings = ad.part(image.blob, image.named['.dynstr'])
    syms = list(struct.iter_unpack('<IBBHQQ', ad.part(image.blob, image.named['.dynsym'])))
    dyn = {va: hex(add) if info == 8 else ad.string(strings, syms[info >> 32][0])
           for va, info, add in struct.iter_unpack('<QQq', ad.part(image.blob, image.named['.rela.dyn']))}
    for item, old_rel, marker in zip(relocations, previous['relocations'], markers, strict=True):
        pos, kind, addend, name = item
        require(addend == -4 and marker in name and body[pos:pos+4] == bytes(4), name)
        dest = ad.signed_target(START, target, pos)
        op, = [i for i in ops.values() if i.address+i.size == START+pos+4]
        require(op.mnemonic in ('call', 'lea') and op.mnemonic == source_ops[op.address].mnemonic,
                hex(op.address))
        require(kind == (2 if op.mnemonic == 'lea' else 9 if 'rip' in op.op_str else 4), name)
        require((pos, kind, hex(dest), dyn.get(dest)) ==
                tuple(old_rel[k] for k in ('offset', 'kind', 'destination', 'linked')), name)
        rel.append(dict(offset=pos, width=4, kind=kind, addend=addend, symbol=name,
                        destination=hex(dest), linked=dyn.get(dest)))
    require(rel[7]['destination'] == '0x2c697a0', 'withdrawal destination')
    comparison = ad.compare(body, target, rel)
    require(comparison['relocation_qualified'] and not comparison['raw_equal'], 'comparison')
    mask = {r['offset']+i: r for r in rel for i in range(4)}
    for pos in range(len(body)):
        altered = ad.mutate(target, pos)
        require(ad.compare(body, altered, rel)['relocation_qualified'] == (pos in mask), pos)
        if pos in mask:
            field = mask[pos]
            require(hex(ad.signed_target(START, altered, field['offset'])) != field['destination'], pos)
    print(f'Two builds agree at {START:#x}..{END:#x}, {len(ops)} instructions')
    print(f'raw={comparison["raw_equal_bytes"]}/{len(body)} fields={len(rel)} '
          f'residual={comparison["non_relocation_difference_offsets"]}')
    print(len(body), 'mutations detected including', len(mask), 'operand bytes')
    result = dict(name='cwithdraw', arm=61, start=START, end=END, length=len(body), symbol=symbol,
                  source_body_sha256=digest(body), target_sha256=digest(target),
                  relocations=rel, comparison=comparison)
    record = dict(sha256=ad.SHA256, builds=[result], baseline=prior, sources=HASHES,
                  controls=len(body), flags=FLAGS, capstone=capstone.__version__,
                  rustc=subprocess.check_output(['rustc', '+1.95.0', '-Vv'], text=True).splitlines())
    return {'records.json': json.dumps(record, indent=2)+'\n', 'rebuilt.hex': body.hex()+'\n'}


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--probe', type=Path, nargs=2, required=True)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    for name, data in audit(*args.probe).items():
        path = HERE / name
        if args.write:
            path.write_text(data)
        require(path.read_bytes() == data.encode(), name)
