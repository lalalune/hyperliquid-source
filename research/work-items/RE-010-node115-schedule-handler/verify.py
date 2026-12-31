#!/usr/bin/env python3
"""RE-010. Join node #115 central arm 18 to the authenticated scheduled-cancel core."""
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
CORE = HERE.parent / 'RE-010-node115-schedule-cancel-source'
spec = importlib.util.spec_from_file_location('account_wrappers', BASE / 'verify.py')
wrappers = importlib.util.module_from_spec(spec)
spec.loader.exec_module(wrappers)
ad = wrappers.ad
require, digest = ad.require, ad.digest
CENTRAL = 0x2bda7c0
ENTRY = 0x2c06530
REQUEST = 0x2c2cb40
TABLE = 0x609f00
SITES = {
    0x2bda7d1: 'mov r15, rcx', 0x2bda7d4: 'mov r12, rdx',
    0x2bdae46: 'mov rcx, qword ptr [r15 + 8]', 0x2bdae4a: 'mov r8, qword ptr [r15 + 0x10]',
    0x2bdae54: 'mov rdx, r12', 0x2bdae57: 'call 0x2c06530',
    0x2c06541: 'mov r14, r8', 0x2c06544: 'mov r15, rcx', 0x2c06547: 'mov r13, rdx',
    0x2c06555: 'call 0x2a8ab70', 0x2c065f8: 'call 0x4717440', 0x2c0660b: 'call 0x3ed25b0',
    0x2c06641: 'mov qword ptr [rsp + 0xb0], 0', 0x2c0664d: 'mov qword ptr [rsp + 0xc0], 0',
    0x2c0666e: 'call 0x2c202b0', 0x2c06673: 'cmp word ptr [rsp + 0x40], 0x1a2',
    0x2c0667a: 'jne 0x2c06708', 0x2c066a4: 'mov r8d, 1', 0x2c066aa: 'call 0x2c206b0',
    0x2c066af: 'cmp word ptr [rsp + 0x40], 0x1a2', 0x2c066b6: 'jne 0x2c06797',
    0x2c066bc: 'mov eax, dword ptr [r13 + 0x10]', 0x2c066c0: 'mov dword ptr [rsp + 0x10], eax',
    0x2c066c4: 'movups xmm0, xmmword ptr [r13]', 0x2c066c9: 'movaps xmmword ptr [rsp], xmm0',
    0x2c066cd: 'movabs rax, 0xccccccccccccccb', 0x2c066d7: 'cmp r14, rax',
    0x2c066da: 'seta al', 0x2c066dd: 'and al, r15b', 0x2c066e0: 'cmp al, 1',
    0x2c066e2: 'jne 0x2c067e8', 0x2c066f5: 'mov word ptr [rbx + 0x10], 0x154',
    0x2c066fb: 'mov qword ptr [rbx + 0x18], 1', 0x2c06703: 'jmp 0x2c06857',
    0x2c067ed: 'mov rdx, rsp', 0x2c067f3: 'mov rcx, r15', 0x2c067f6: 'mov r8, r14',
    0x2c067f9: 'call 0x2c2cb40', 0x2c067fe: 'cmp word ptr [rsp + 0x40], 0x1a2',
    0x2c06805: 'jne 0x2c0680b', 0x2c06807: 'mov al, 0xe', 0x2c06857: 'mov al, 0xf',
    0x2c06859: 'mov byte ptr [rbx], al',
    0x2c2cb51: 'mov r12, r8', 0x2c2cb54: 'mov r13, rcx', 0x2c2cb79: 'call 0x2a8ae60',
    0x2c2cb7e: 'cmp rax, 0x5f5e100', 0x2c2cb96: 'mov word ptr [rbx], 0x11d',
    0x2c2cba5: 'test r13b, 1', 0x2c2cba9: 'je 0x2c2cd2a',
    0x2c2cc5a: 'mov rax, qword ptr [r15 + 0x60]', 0x2c2ce90: 'cmp qword ptr [rax], 9',
}


def build(probe):
    with TemporaryDirectory() as tmp:
        directory = Path(tmp)
        inputs = {
            BASE / 'main.rs': '6ff318fea58a21424e1678f14d35a9e9ddb8e176e2f1dc87b7f1229427d23612',
            wrappers.HARNESS / 'ad_res_unit/src/other.rs':
                '9e4282c1b944d92c379f6529b412b8a280a90f935ca44fd28ee86eb60d027157',
            wrappers.HARNESS / 'Cargo.lock':
                '37e4d106956bca302ab7ebe8458b444565a715528607b4061182396de05e6630',
        }
        for path, expected in inputs.items():
            require(digest(path.read_bytes()) == expected, path.name)
            if path.suffix == '.rs':
                shutil.copyfile(path, directory / path.name)
        subprocess.run(['patch', '-s', '--fuzz=0', 'main.rs'], cwd=tmp, check=True,
                       input=(HERE / 'schedule.patch').read_bytes())
        deps = probe.resolve() / 'release/deps'
        cmd = ['rustc', '+1.95.0', '-O', '--edition=2021', '-Coverflow-checks=yes',
               '-Ccodegen-units=16', '-Clto=thin', '--emit=obj', '-L', 'dependency=' + str(deps)]
        for name in ('eq_lib', 'indexmap', 'tikv_jemallocator'):
            lib, = deps.glob('lib' + name + '-*.rlib')
            cmd += ['--extern', f'{name}={lib}']
        subprocess.run(cmd + ['main.rs'], cwd=tmp, check=True)
        rows = []
        for file in directory.glob('main.main.*.rcgu.o'):
            obj = file.read_bytes()
            for names, body, fields in ad.object_functions(obj):
                for symbol in names:
                    if 'e2b_schedule17h' in symbol:
                        rel = ad.symbols(obj, symbol)
                        require(fields == [r[:3] for r in rel], 'ELF fields')
                        rows.append((symbol, body, rel))
        row, = rows
        return row


def render(probes):
    image = ad.load_image()
    core = (CORE / 'records.json').read_bytes()
    require(digest(core) == 'dd736e458450b3e1ce492ef2ac2c3e5d359ce82adc8149704b901ed27fb86e84',
            'core packet')
    implementation = ad.ROOT / 'src/node115-schedule-cancel/lib.rs'
    require(digest(implementation.read_bytes()) ==
            'cb754a4233ad6bf4dfb217ffd37954f1fc7f69f0057fbb97ece63c360af9584b', 'request source')
    row = json.loads((ad.CLOSURE / 'records.json').read_text())['router_handler_fdes'][18]
    require(row['index'] == 18 and int(row['start'], 16) == ENTRY and row['tag'] == '0x98',
            'closure')
    cell = ad.read(image, TABLE + 18*4, 4)
    require(TABLE + struct.unpack('<i', cell)[0] == 0x2bdae46, 'jump cell')
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    roots, ops, buffers = [], {}, {}
    for va in (CENTRAL, ENTRY, REQUEST):
        start, end = image.exact_fde(va)
        raw = ad.read(image, va, end-start)
        buffers[va] = raw
        decoded = list(md.disasm(raw, start))
        require(va == start and sum(i.size for i in decoded) == len(raw), 'full decode')
        ops.update({i.address: i for i in decoded})
        roots.append(dict(start=hex(va), end=hex(end), sha256=digest(raw), count=len(decoded)))
    require(roots[2]['sha256'] == json.loads(core)['windows'][0]['sha256'], 'request FDE')
    require(len(buffers[ENTRY]) == row['size'] == 881, 'wrapper extent')
    selected = []

    def check(va, data):
        ins = next(md.disasm(data, va), None)
        require(ins and ins.size == len(data) and f'{ins.mnemonic} {ins.op_str}' == SITES[va],
                hex(va))

    for va in SITES:
        raw = bytes(ops[va].bytes)
        check(va, raw)
        selected.append(dict(va=hex(va), offset=image.offset(va), raw=raw.hex(), op=SITES[va]))
        try:
            check(va, ad.mutate(raw, len(raw)-1))
        except ValueError:
            continue
        raise ValueError(f'undetected operand mutation {va:#x}')
    print(f'{len(roots)} FDEs, {len(selected)} independently rejected site mutations')
    left, right = probes
    require(left.resolve() != right.resolve(), 'distinct probe builds')
    symbol, body, fields = build(left)
    require((symbol, body, fields) == build(right), 'rebuild drift')
    target = buffers[ENTRY]
    require(len(body) == 879 and len(target) == 881, 'negative result')
    print(f'Unmatched ScheduleCancel, target {len(target)}, rebuilt {len(body)}')
    rebuilt = dict(symbol=symbol, size=len(body), sha256=digest(body),
                   relocations=[dict(offset=o, kind=t, width=4, addend=a, symbol=s)
                                for o, t, a, s in fields],
                   status='unequal extent, no mask or credit')
    record = dict(sha256=ad.SHA256, cell=cell.hex(), fdes=roots, sites=selected, rebuilt=rebuilt)
    return {'records.json': json.dumps(record, indent=2, sort_keys=True) + '\n', 'rebuilt.hex': body.hex() + '\n'}


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--probe', type=Path, nargs=2, required=True)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    for name, value in render(args.probe).items():
        path = HERE / name
        if args.write:
            path.write_text(value)
        require(path.read_bytes() == value.encode(), 'drift ' + name)
