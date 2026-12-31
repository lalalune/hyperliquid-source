#!/usr/bin/env python3
"""RE-010. Compare the complete node #115 GovVote wrapper."""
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
PREVIOUS = HERE.parent / 'RE-010-node115-governance-handlers'
spec = importlib.util.spec_from_file_location('gov', PREVIOUS / 'verify.py')
gov = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gov)
ad = gov.ad
require, digest = ad.require, ad.digest
START, END = 0x2c19100, 0x2c1960a
VOTE = 0x3c33f10
SLOTS = {0x64dfb50: 'memcmp', 0x64df620: 0x1680cbf, 0x64df4c0: 0x1680cab,
         0x6493b30: 0x449ca9, 0x64e5bc0: VOTE}
SYMBOLS = {**gov.wrappers.HELPERS, '4drop17h': 0x2474630, 'boundary4vote17h': 0x64e5bc0}
FLAGS = ['-Cllvm-args=--machine-sink-split-probability-threshold=100',
         '-Cllvm-args=--tail-dup-size=1', '-Ccodegen-units=16', '-Clto=thin', '--emit=obj']


def compile_vote(probe):
    harness = gov.wrappers.HARNESS
    other = harness / 'ad_res_unit/src/other.rs'
    require(digest(other.read_bytes()) ==
            '9e4282c1b944d92c379f6529b412b8a280a90f935ca44fd28ee86eb60d027157', 'other.rs')
    require(digest((harness / 'Cargo.lock').read_bytes()) ==
            '37e4d106956bca302ab7ebe8458b444565a715528607b4061182396de05e6630', 'Cargo.lock')
    with TemporaryDirectory() as tmp:
        directory = Path(tmp)
        shutil.copyfile(other, directory / 'other.rs')
        source = directory / 'main.rs'
        base = gov.BASE / 'main.rs'
        shutil.copyfile(base, source)
        for patch, expected in (
            (PREVIOUS / 'handlers.patch', '41caf17efc19da484c2db9bcf1fbcf0f17fb86cc442145067cdb2d15a2c185bc'),
            (HERE / 'vote.patch', 'ea7e5819db90e898c7e8c88567eb8a08390c8724221586b5f909ec010eb556fd'),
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
                symbol = next((n for n in names if 'e2b_gov17h' in n), None)
                if symbol:
                    rel = ad.symbols(obj, symbol)
                    require(fields == [r[:3] for r in rel], symbol)
                    found.append((symbol, body, rel))
        result, = found
        return result


def builds(left, right):
    require(left.resolve() != right.resolve(), 'distinct build directories')
    for name, expected in {
        'verify.py': '03c65c708395fb2e635849d2a80e569f9822dbfbdc1d461120628a93be926b72',
        'boundary.rs': '873985900f2ee74f707283ce1790a0f6a4b5706e7a31d32b3d248910cbcb3525',
        'handlers.patch': '116afd0d9d90fd8dc2d3e4cb7171cf7edbb9229ef6820850a558f854a062bfdd',
    }.items():
        require(digest((PREVIOUS / name).read_bytes()) == expected, name)
    previous = json.loads((PREVIOUS / 'records.json').read_bytes())
    require(previous['sha256'] == ad.SHA256, 'previous target')
    old = gov.build(left)[1]
    require(old == bytes.fromhex((PREVIOUS / 'rebuilt.hex').read_text()) and
            len(old) == previous['rebuilt']['size'] == 1304, 'prior extent')
    print('Prior GovVote probe reproduced', len(old), 'bytes')
    first = compile_vote(left)
    require(first == compile_vote(right), 'probe disagreement')
    return first


def audit(image, result):
    symbol, body, fields = result
    row = json.loads((ad.CLOSURE / 'records.json').read_bytes())['router_handler_fdes'][50]
    require(row['index'] == 50 and row['tag'] == '0xb8' and
            (int(row['start'], 16), int(row['end'], 16)) == image.exact_fde(START) == (START, END),
            'closure')
    require(ad.read(image, 0x609f00 + 50*4, 4) == struct.pack('<i', 0x2bda8fb - 0x609f00)
            and ad.read(image, 0x2bda90b, 5) == b'\xe8' + struct.pack('<i', START - 0x2bda910),
            'central entry')
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    raw = ad.read(image, START, END-START)
    ops = list(md.disasm(raw, START))
    require(sum(i.size for i in ops) == len(body) == len(raw) == 1290, 'full extent')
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
            require(typ == 2 and sym.startswith('anon.') and op.address == 0x2c195d6, sym)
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
    for dest in (VOTE,):
        left, right = image.exact_fde(dest)
        buf = ad.read(image, left, right-left)
        require(sum(i.size for i in md.disasm(buf, left)) == len(buf), 'callee extent')
        calls[hex(dest)] = dict(end=hex(right), sha256=digest(buf))
    require(len(rel) == 14, 'relocation count')
    summary = ad.compare(body, raw, rel)
    require(summary['relocation_qualified'] and not summary['raw_equal'], 'residual differences')
    controls = []
    for r in rel:
        off = r['offset']
        mutated = ad.mutate(raw, off)
        require(ad.compare(body, mutated, rel)['relocation_qualified'] and
                ad.signed_target(START, mutated, off) != int(r['destination'], 16), 'operand')
        controls.append(f'operand +{off}')
    for pos in range(len(body)):
        if any(r['offset'] <= pos < r['offset'] + 4 for r in rel):
            continue
        require(not ad.compare(ad.mutate(body, pos), raw, rel)['relocation_qualified'], hex(START+pos))
    checks = len(body) - len(rel)*4
    build = dict(arm=50, name='gov-vote', symbol=symbol, start=START, end=END,
                 length=len(body), callee=hex(VOTE), target_sha256=digest(raw),
                 source_body_sha256=digest(body), relocations=rel, comparison=summary)
    print(f'50 {START:#x}..{END:#x} raw={summary["raw_equal_bytes"]}/{len(body)} '
          f'fields={len(rel)} vote={VOTE:#x} residual={summary["non_relocation_difference_offsets"]}')
    print(f'{len(controls)} operand and {checks} non-relocation corruption checks passed')
    report = dict(sha256=ad.SHA256, builds=[build], operand_controls=controls,
                  byte_controls=checks, callees=calls,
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
