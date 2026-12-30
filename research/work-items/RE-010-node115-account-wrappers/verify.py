#!/usr/bin/env python3
"""RE-010. Validate combined account wrapper FDEs and retain failed comparisons."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile

import capstone

HERE = Path(__file__).resolve().parent
source = HERE.parent / "RE-010-node115-dispatch-admission/verify.py"
spec = importlib.util.spec_from_file_location("dispatch_admission", source)
ad = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ad)
require, digest, read = ad.require, ad.digest, ad.read
HARNESS = ad.PREVIOUS / 'harness'
VECTORS = HERE.parent / 'fees-ledger-maps-115/vectors.tsv'
ROOTS = {
    'claim': {5: 0x2bfb830}, 'spot': {28: 0x2ceb570},
    'reassess': {64: 0x2bed270}, 'enable': {72: 0x2c767d0}, 'agent': {78: 0x2c767d0},
    'dexvalue': {7: 0x283b2e0, 13: 0x273f660, 42: 0x283cf80, 44: 0x283c6b0,
                 48: 0x246cd10, 51: 0x23989e0},
    'dexref': {10: 0x262aa00, 32: 0x23994a0, 59: 0x239d920},
    'outcomevalue': {79: 0x283b5b0, 88: 0x2668210},
    'delegate': {34: 0x2c68bb0}, 'reserve': {66: 0x2c69b70}, 'withdraw': {61: 0x2c697a0},
    'nop': {0: None},
    'value': {1: 0x2cf0c40, 6: 0x285c7e0, 8: 0x2a1dd50, 21: 0x285c300,
              25: 0x2830710, 27: 0x2948700, 45: 0x283cc50, 55: 0x2385530,
              80: 0x285d2e0, 84: 0x2962880},
    'borrow': {9: 0x2399040, 49: 0x2484830, 83: 0x285eb90, 85: 0x2cfe960,
               86: 0x283ad10, 87: 0x294fdd0},
    'ack': {47: 0x2c02dd0, 74: 0x2c74a70},
    'validator': {17: 0x2c77640}, 'vault': {43: 0x2bde430}, 'deploy': {90: 0x283c2d0},
}
SINKS = dict(delegate='8delegate17h', reserve='7reserve17h', withdraw='8withdraw17h',
             claim='credit', spot='sink_spot', reassess='reassess', enable='abstract_user',
             agent='abstract_user', dexvalue='sink_value', dexref='sink_ref',
             outcomevalue='sink_value', value='sink_value', borrow='sink_ref', ack='3ack17h',
             validator='9validator17h', vault='5vault17h', deploy='outcome_deploy')
HELPERS = {
    'alias_override': 0x2a8ab70, '4hash17h': 0x4717440, 'get_index_of': 0x3ed25b0,
    'memcmp': 0x64dfb50, 'check117h': 0x2c202b0, 'check217h': 0x2c206b0,
    'dying_next': 0x2443a40, 'panic_bounds_check': 0x64df620,
    '_Unwind_Resume': 0x63f0a50, 'panic_in_cleanup': 0x64df4c0,
    'insert_key': 0x243d590,
}


def build(directory, target, test=False, first_try=False):
    other = HARNESS / 'ad_res_unit/src/other.rs'
    require(digest(other.read_bytes()) ==
            '9e4282c1b944d92c379f6529b412b8a280a90f935ca44fd28ee86eb60d027157', 'other.rs')
    require(digest((HARNESS / 'Cargo.lock').read_bytes()) ==
            '37e4d106956bca302ab7ebe8458b444565a715528607b4061182396de05e6630', 'Cargo.lock')
    for f in (HERE / 'main.rs', other):
        shutil.copyfile(f, directory / f.name)
    if first_try:
        subprocess.run(['patch', '-s', 'main.rs'], cwd=directory, check=True,
                       input=(HERE / 'first-try.patch').read_bytes())
    deps = target.resolve() / 'release/deps'
    cmd = ['rustc', '+1.95.0', '-O', '--edition=2021', '-Coverflow-checks=yes',
           '-Ccodegen-units=16', '-Clto=thin', '-L', 'dependency=' + str(deps)]
    for name in ('eq_lib', 'indexmap', 'tikv_jemallocator'):
        lib, = deps.glob('lib' + name + '-*.rlib')
        cmd += ['--extern', f'{name}={lib}']
    subprocess.run(cmd + ['--emit=obj', 'main.rs'], cwd=directory, check=True)
    if test:
        subprocess.run(cmd + ['--test', 'main.rs', '-o', 'vectors'], cwd=directory, check=True)
        subprocess.run(['./vectors', '--exact', 'probe_address_hash'], cwd=directory,
                       env=dict(os.environ, HASH_VECTORS=str(VECTORS)), check=True)
    out = {}
    for file in sorted(directory.glob('main.main.*.rcgu.o')):
        obj = file.read_bytes()
        for names, body, fields in ad.object_functions(obj):
            for key in ROOTS:
                symbol = next((s for s in names if 'e2b_' + key + '17h' in s), None)
                if symbol is None:
                    continue
                rel = ad.symbols(obj, symbol)
                require(fields == [x[:3] for x in rel] and key not in out, symbol)
                out[key] = (symbol, body, rel)
    expected = ({'claim', 'spot', 'reassess', 'enable', 'agent', 'dexvalue', 'dexref', 'outcomevalue'}
                if first_try else ROOTS.keys())
    require(out.keys() == expected, 'missing comparison')
    return {key: out[key] for key in ROOTS if key in out}


def dust(im):
    start, end = im.exact_fde(0x2ceb570)
    raw = read(im, start, end - start)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    ops = list(md.disasm(raw, start))
    require(ops[-1].address + ops[-1].size == end, 'spot decode')
    expected = {
        0x2ceb679: 'call 0x24cd450', 0x2ceb683: 'cmp byte ptr [r14 + 0x42ac], 0',
        0x2ceb68d: 'mov word ptr [rbp + 0x10], 0x108',
        0x2ceb69d: 'mov word ptr [rbp + 0x10], 0x1c', 0x2ceb794: 'mov ax, 0x147',
        0x2ceb798: 'test byte ptr [rsp + 0xc], 1', 0x2ceb7b5: 'call 0x243f0e0',
        0x2ceb7c1: 'mov ax, 0x148', 0x2ceb7c5: 'cmp byte ptr [rsp + 0xc], 1',
        0x2ceb80f: 'call 0x26dc590', 0x2ceb81b: 'mov ax, 0x148',
        0x2ceb81f: 'test byte ptr [rsp + 0xc], 1',
    }
    lines = ['va\tfile_offset\tbytes\tinstruction']
    for op in ops:
        desc = op.mnemonic + ' ' + op.op_str
        if op.address in expected:
            require(expected.pop(op.address) == desc, desc)
        if op.mnemonic in ('cmp', 'test', 'call', 'lea') or op.address in (
                0x2ceb68d, 0x2ceb69d, 0x2ceb794, 0x2ceb7c1, 0x2ceb81b):
            lines.append(f'{op.address:#x}\t{im.offset(op.address):#x}\t{op.bytes.hex()}\t{desc}')
    require(not expected, 'missing checks')
    return digest(raw), '\n'.join(lines) + '\n'


def audit(im, roots, first_try=False):
    fd = json.loads((ad.CLOSURE / 'records.json').read_text(encoding="utf-8"))['router_handler_fdes']
    scope = {row['index']: row for row in fd}
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    strings = ad.part(im.blob, im.named['.dynstr'])
    syms = list(struct.iter_unpack('<IBBHQQ', ad.part(im.blob, im.named['.dynsym'])))
    dyn = {va: hex(add) if info == 8 else ad.string(strings, syms[info >> 32][0])
           for va, info, add in struct.iter_unpack('<QQq', ad.part(im.blob, im.named['.rela.dyn']))}
    require(dyn[0x64dfb50] == 'memcmp', 'comparison slot')
    require(read(im, 0x5ff7b8, 12) == struct.pack('<III', 0xf6401a, 0, 0), 'reassess value')
    # Two distinct cleanup clones occur in the singleton-key wrappers.
    drops = []
    bodies = []
    for va in (0x242a8d0, 0x2474630):
        start, end = im.exact_fde(va)
        raw = read(im, start, end - start)
        ops = list(md.disasm(raw, start))
        calls = [op for op in ops if op.mnemonic == 'call']
        require(len(raw) == 139 and len(calls) == 1 and calls[0].op_str == '0x2443a40', 'drop')
        off = calls[0].address + 1 - start
        drops.append(dict(start=hex(va), sha256=digest(raw), call_field=off))
        bodies.append(raw[:off] + raw[off + 4:])
    require(bodies[0] == bodies[1], 'drop clone difference outside rel32')
    builds, hexes, controls = [], [], []
    offset = 0
    for key, (symbol, body, fields) in roots.items():
        cases = ROOTS[key]
        hexes.append(body.hex())
        for arm, sink in cases.items():
            start, end = im.exact_fde(int(scope[arm]['start'], 16))
            raw = read(im, start, end - start)
            require(len(raw) == len(body) == scope[arm]['size'], key)
            ops = list(md.disasm(raw, start))
            require(ops[-1].address + ops[-1].size == end, 'partial body')
            rel = []
            for off, kind, add, sym in fields:
                dest = ad.signed_target(start, raw, off)
                op, = [o for o in ops if o.address + o.size == start + off + 4]
                require(op.mnemonic in ('call', 'lea') and add == -4, 'relocation instruction')
                if op.mnemonic == 'lea':
                    want = 0x5ff7b8 if '.rodata.' in sym else 0x6493b30
                    require(kind == 2, sym)
                else:
                    want = next((addr for pat, addr in HELPERS.items() if pat in sym), None)
                    if sink is not None and SINKS[key] in sym:
                        want = sink
                    if 'BTreeMap' in sym and 'drop' in sym:
                        second = any('BTreeMap' in r['symbol'] and 'drop' in r['symbol'] for r in rel)
                        want = 0x242a8d0 if second and arm in (32, 48, 51, 59) else 0x2474630
                    require(kind == (9 if 'rip' in op.op_str else 4), sym)
                require(want == dest, f'{key} {start+off:#x} {sym} {dest:#x}')
                rel.append(dict(offset=off, width=4, kind=kind, addend=add, symbol=sym,
                                destination=hex(dest), linked=dyn.get(dest)))
            expected = set(ad.HELPERS)
            if sink is not None:
                im.exact_fde(sink)
                expected.add(sink)
            require(expected <= {int(r['destination'], 16) for r in rel}, key)
            result = ad.compare(body, raw, rel)
            diffs = result['non_relocation_difference_offsets']
            print(f'{arm:2} {key:12} {start:#x} {len(raw)} B raw={result["raw_equal_bytes"]}'
                  f' fields={len(rel)} residual={diffs}', flush=True)
            if result['relocation_qualified']:
                require(not ad.compare(ad.mutate(body, 0), raw, rel)['relocation_qualified'], key)
                controls.append(f'arm {arm} opcode')
                dest = sink if sink is not None else ad.HELPERS[-1]
                off, = [r['offset'] for r in rel if r['destination'] == hex(dest)]
                changed = ad.mutate(raw, off)
                require(ad.compare(body, changed, rel)['relocation_qualified'] and
                        ad.signed_target(start, changed, off) != dest, 'call mutation')
                controls.append(f'arm {arm} masked ' + ('sink' if first_try else 'call'))
            elif first_try:
                require(len(diffs) == 2 and all((body[i], raw[i]) == (0x18, 0x38)
                                                for i in diffs), 'unexpected stack difference')
            else:
                require(len(diffs) == {90: 5, 61: 14}.get(arm), 'unexpected residual')
            builds.append(dict(name=key, arm=arm, symbol=symbol, start=start, end=end,
                               length=len(body), source_offset=offset, source_body_sha256=digest(body),
                               target_sha256=digest(raw), sink=hex(sink) if sink else None, relocations=rel,
                               comparison=result))
        offset += len(body)
    spot, lines = dust(im)
    data = dict(sha256=ad.SHA256, spot_sha256=spot, drops=drops, builds=builds, controls=controls)
    if first_try:
        require(sum(not r['comparison']['relocation_qualified'] for r in builds) == 11,
                'first attempt')
        return {'negative.json': json.dumps(data, indent=2) + '\n',
                'negative.hex': '\n'.join(hexes) + '\n'}
    require(len(controls) == 78 and len(builds) == 41, 'combined attempt')
    return {'records.json': json.dumps(data, indent=2) + '\n',
            'rebuilt.hex': '\n'.join(hexes) + '\n', 'dust.tsv': lines}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--probe', nargs=2, type=Path, required=True)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    require(args.probe[0].resolve() != args.probe[1].resolve(), 'distinct dependency builds')
    with tempfile.TemporaryDirectory() as a, tempfile.TemporaryDirectory() as b:
        roots = build(Path(a), args.probe[0], True)
        require(roots == build(Path(b), args.probe[1], False), 'rebuild drift')
    im = ad.load_image()
    print('First attempt before the fallible key conversion', flush=True)
    with tempfile.TemporaryDirectory() as a:
        original = build(Path(a), args.probe[0], first_try=True)
        for name, text in audit(im, original, first_try=True).items():
            require((HERE / name).read_bytes() == text.encode(), name + ' drift')
    print('Combined build', flush=True)
    for name, text in audit(im, roots).items():
        path = HERE / name
        if args.write:
            path.write_text(text, encoding="utf-8")
        require(path.read_bytes() == text.encode(), name + ' drift')


if __name__ == '__main__':
    main()
