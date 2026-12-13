#!/usr/bin/env python3
"""RE-010. Compare the complete node #115 SubAccountModify wrapper."""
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
START, END, SLOT, WRITER = 0x2c03970, 0x2c03ec2, 0x64e6a58, 0x366b0d0
SLOTS = {0x64dfb50: 'memcmp', 0x64df620: 0x1680cbf, 0x64df4c0: 0x1680cab,
         0x6493b30: 0x449ca9, 0x64df480: 0x6355830, 0x64df508: 'memcpy',
         0x64df498: 0x141e264, SLOT: WRITER}
SYMBOLS = {**validator.SYMBOLS, 'boundary3sub17h': SLOT}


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
            if r['arm'] == 31]
    require(old['size'] == 1362 and len(bytes.fromhex(old['rebuilt'])) == 1359, 'prior gap')
    with TemporaryDirectory() as tmp:
        directory = Path(tmp)
        source = directory / 'main.rs'
        base = validator.BASE / 'main.rs'
        shutil.copyfile(base, source)
        for patch, expected in (
            (PREVIOUS / 'handlers.patch', '8e9caa0de72a45ca18ff4aaa2e1509ff162d9ca235948b69a9f9c38b249c36a1'),
            (HERE / 'modify.patch', 'a2366a83658cd1f5b727615dcf1847e5768205b4bdc540db5491ec956d34aace'),
        ):
            subprocess.run(['patch', '-s', '--fuzz=0', 'main.rs'], cwd=tmp, check=True,
                           input=patch.read_bytes())
            require(digest(source.read_bytes()) == expected, 'source after ' + patch.name)
        delta = difflib.unified_diff(base.read_text().splitlines(True), source.read_text().splitlines(True),
                                     fromfile='a/main.rs', tofile='b/main.rs')
        (directory / 'handlers.patch').write_text(''.join(delta))
        shutil.copyfile(PREVIOUS / 'boundary.rs', directory / 'boundary.rs')
        validator.HERE = directory
        validator.ROOTS = {'sub': (31, START, SLOT, WRITER)}
        validator.SHORT = {}
        a = validator.compile_roots(left)
        require(a == validator.compile_roots(right), 'probe disagreement')
        return a['sub']


def audit(image, result):
    symbol, body, fields = result
    row = json.loads((ad.CLOSURE / 'records.json').read_bytes())['router_handler_fdes'][31]
    require(row['index'] == 31 and row['tag'] == '0xa5' and
            (int(row['start'], 16), int(row['end'], 16)) == image.exact_fde(START) == (START, END),
            'closure')
    require(ad.read(image, 0x609f00 + 31*4, 4) == struct.pack('<i', 0x2bdad1f - 0x609f00)
            and ad.read(image, 0x2bdad2f, 5) == b'\xe8' + struct.pack('<i', START - 0x2bdad34),
            'central entry')
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    raw = ad.read(image, START, END-START)
    ops = list(md.disasm(raw, START))
    require(sum(i.size for i in ops) == len(body) == len(raw) == 1362, 'full extent')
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
            require(typ == 2 and sym.startswith('anon.') and op.address == 0x2c03e80, sym)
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
    wstart, wend = image.exact_fde(WRITER)
    writer = ad.read(image, wstart, wend-wstart)
    stores = {0x366b0e0: 'mov r15, rcx',
              0x366b0e9: 'mov rbx, qword ptr [rcx]',
              0x366b0ef: 'neg rax',
              0x366b0f2: 'jno 0x366b1a2',
              0x366b114: 'lea rax, [r15 + 0x18]',
              0x366b12f: 'movdqu xmm1, xmmword ptr [rax]',
              0x366b13d: 'movd xmm2, dword ptr [rax + 0x10]',
              0x366b14e: 'add r13, 0x40',
              0x366b1a2: 'mov r8, qword ptr [r15 + 0x10]',
              0x366b1a6: 'cmp r8, 0x64',
              0x366b1c4: 'mov rcx, qword ptr [r15 + 8]',
              0x366b1e7: 'call 0x366b350'}
    wops = list(md.disasm(writer, wstart))
    require(wstart == WRITER and sum(i.size for i in wops) == len(writer), 'writer extent')
    require({op.address: f'{op.mnemonic} {op.op_str}' for op in wops if op.address in stores}
            == stores, 'writer argument shape')
    summary = ad.compare(body, raw, rel)
    require(summary['relocation_qualified'] and not summary['raw_equal'], 'residual differences')
    controls = []
    for r in rel:
        off = r['offset']
        mutated = ad.mutate(raw, off)
        require(ad.compare(body, mutated, rel)['relocation_qualified'] and
                ad.signed_target(START, mutated, off) != int(r['destination'], 16), 'operand')
        controls.append(f'operand +{off}')
    for va in (START, 0x2c03c6f, 0x2c03c72, 0x2c03d8b, 0x2c03d94, 0x2c03daf,
               0x2c03dc5, 0x2c03dcc, 0x2c03dd7, 0x2c03e05, 0x2c03e0d):
        require(not ad.compare(ad.mutate(body, va-START), raw, rel)['relocation_qualified'], hex(va))
        controls.append(f'opcode {va:#x}')
    build = dict(arm=31, name='sub_account_modify', symbol=symbol, start=START, end=END,
                 length=len(body), writer=hex(WRITER), target_sha256=digest(raw),
                 source_body_sha256=digest(body), relocations=rel, comparison=summary)
    print(f'31 {START:#x}..{END:#x} raw={summary["raw_equal_bytes"]}/{len(body)} '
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
            path.write_text(data)
        require(path.read_bytes() == data.encode(), name)
