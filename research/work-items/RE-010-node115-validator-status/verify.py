#!/usr/bin/env python3
"""RE-010. Compare the complete node #115 validator status wrapper."""
import argparse
import difflib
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
START, END, WRITER = 0x2c143d0, 0x2c149a8, 0x2dbf9f0
SLOTS = {0x64dfb50: 'memcmp', 0x64df620: 0x1680cbf, 0x64df4c0: 0x1680cab,
         0x6493b30: 0x449ca9}
SYMBOLS = dict(validator.wrappers.HELPERS, **{'4drop17h': 0x2474630, '6status17h': WRITER})


def builds(left, right):
    require(left.resolve() != right.resolve(), 'distinct build directories')
    for name, expected in {
        'verify.py': '6fee243f5a04da2ea6eb87da31f5ebde67bf61b485aa5026619c9d5509ec6b38',
        'boundary.rs': 'e4b179b83972f431eb6d3c9d4b3f81f438271c7c685605426d99c86800ab8e15',
        'handlers.patch': '77a3d221ed27fa9fb345e3edb384e60d2d726d6a0710c7e19811ecc8546f0eb1',
        'records.json': 'a0f0649a674e13d1fe8c78c4dca3317b070172c91dd85c2a628e0d10cccfb70e',
    }.items():
        require(digest((PREVIOUS / name).read_bytes()) == expected, name)
    old, = [r for r in json.loads((PREVIOUS / 'records.json').read_bytes())['unmatched']
            if r['arm'] == 23]
    require(old['size'] == 1496 and len(bytes.fromhex(old['rebuilt'])) == 1481, 'prior gap')
    with TemporaryDirectory() as tmp:
        directory = Path(tmp)
        source = directory / 'main.rs'
        base = validator.BASE / 'main.rs'
        shutil.copyfile(base, source)
        for patch, expected in (
            (PREVIOUS / 'handlers.patch', '8e9caa0de72a45ca18ff4aaa2e1509ff162d9ca235948b69a9f9c38b249c36a1'),
            (HERE / 'status.patch', '86dc8d1bb443834262e4f47aca919e31d495a0cf1092a424867a19d13c269e06'),
        ):
            subprocess.run(['patch', '-s', '--fuzz=0', 'main.rs'], cwd=tmp, check=True,
                           input=patch.read_bytes())
            require(digest(source.read_bytes()) == expected, 'source after ' + patch.name)
        delta = difflib.unified_diff(base.read_text(encoding="utf-8").splitlines(True), source.read_text(encoding="utf-8").splitlines(True),
                                     fromfile='a/main.rs', tofile='b/main.rs')
        (directory / 'handlers.patch').write_text(''.join(delta), encoding="utf-8")
        shutil.copyfile(PREVIOUS / 'boundary.rs', directory / 'boundary.rs')
        validator.HERE = directory
        validator.ROOTS = {'status': (23, START, WRITER, WRITER)}
        validator.SHORT = {}
        a = validator.compile_roots(left)
        require(a == validator.compile_roots(right), 'probe disagreement')
        return a['status']


def audit(image, result):
    symbol, body, fields = result
    row = json.loads((ad.CLOSURE / 'records.json').read_bytes())['router_handler_fdes'][23]
    require(row['index'] == 23 and row['tag'] == '0x9d' and
            (int(row['start'], 16), int(row['end'], 16)) == image.exact_fde(START) == (START, END),
            'closure')
    require(ad.read(image, 0x609f00 + 23*4, 4) == struct.pack('<i', 0x2bdafb4 - 0x609f00)
            and ad.read(image, 0x2bdafc4, 5) == b'\xe8' + struct.pack('<i', START - 0x2bdafc9),
            'central entry')
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    raw = ad.read(image, START, END-START)
    ops = list(md.disasm(raw, START))
    require(sum(i.size for i in ops) == len(body) == len(raw) == 1496, 'full extent')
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
            require(typ == 2 and sym.startswith('anon.') and op.address == 0x2c14974, sym)
            expected = 0x6493b30
        else:
            require(op.mnemonic == 'call' or
                    (op.address == 0x2c1471e and op.mnemonic == 'mov' and sym == 'memcmp'), sym)
            require(typ == (9 if 'rip' in op.op_str else 4), (sym, typ))
            expected, = [v for k, v in SYMBOLS.items() if k in sym]
        address = ad.signed_target(START, raw, off)
        require(addend == -4 and address == expected, f'{sym} {address:#x}')
        binding = dyn.get(address)
        rel.append(dict(offset=off, width=4, kind=typ, addend=addend, symbol=sym,
                        destination=hex(address), linked=hex(binding) if isinstance(binding, int) else binding))
    require({*ad.HELPERS, WRITER, *SLOTS} <= {int(r['destination'], 16) for r in rel}, 'targets')
    wstart, wend = image.exact_fde(WRITER)
    writer = ad.read(image, wstart, wend-wstart)
    stores = {0x2dbfa0e: 'mov qword ptr [rsp + 0x10], rdi',
              0x2dbfe10: 'mov rax, qword ptr [rsp + 0x10]',
              0x2dbfe1e: 'mov dword ptr [rax + 0x20], ecx',
              0x2dbfe2b: 'movups xmmword ptr [rax + 0x10], xmm1',
              0x2dbfe2f: 'movups xmmword ptr [rax], xmm0',
              0x2dbfea2: 'mov rax, qword ptr [rsp + 0x10]',
              0x2dbfea7: 'jne 0x2dbfebd',
              0x2dbfebd: 'mov byte ptr [rax + 0xc], 2'}
    wops = list(md.disasm(writer, wstart))
    require(wstart == WRITER and sum(i.size for i in wops) == len(writer), 'writer extent')
    require({op.address: f'{op.mnemonic} {op.op_str}' for op in wops if op.address in stores}
            == stores, 'writer return shape')
    summary = ad.compare(body, raw, rel)
    require(summary['relocation_qualified'] and not summary['raw_equal'], 'residual differences')
    controls = []
    for r in rel:
        off = r['offset']
        mutated = ad.mutate(raw, off)
        require(ad.compare(body, mutated, rel)['relocation_qualified'] and
                ad.signed_target(START, mutated, off) != int(r['destination'], 16), 'operand')
        controls.append(f'operand +{off}')
    for va in (START, 0x2c148df, 0x2c1490c, 0x2c1492f, 0x2c14944, 0x2c14949):
        require(not ad.compare(ad.mutate(body, va-START), raw, rel)['relocation_qualified'], hex(va))
        controls.append(f'opcode {va:#x}')
    build = dict(arm=23, name='validator_status', symbol=symbol, start=START, end=END,
                 length=len(body), writer=hex(WRITER), target_sha256=digest(raw),
                 source_body_sha256=digest(body), relocations=rel, comparison=summary)
    print(f'23 {START:#x}..{END:#x} raw={summary["raw_equal_bytes"]}/{len(body)} '
          f'fields={len(rel)} writer={WRITER:#x} residual={summary["non_relocation_difference_offsets"]}')
    print(f'{len(controls)} mutation controls passed')
    report = dict(sha256=ad.SHA256, builds=[build], controls=controls,
                  writer=dict(start=hex(wstart), end=hex(wend), sha256=digest(writer),
                              sites={hex(k): v for k, v in stores.items()}))
    return {'records.json': json.dumps(report, indent=2) + '\n', 'rebuilt.hex': body.hex() + '\n'}


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--probe', nargs=2, type=Path, required=True)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    for name, data in audit(ad.load_image(), builds(*args.probe)).items():
        path = HERE / name
        if args.write:
            path.write_text(data, encoding="utf-8")
        require(path.read_bytes() == data.encode(), name)
