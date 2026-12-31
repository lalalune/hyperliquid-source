"""RE-012 static TCP client write timeout checks. No aligned-byte credit."""
import argparse
import json
from pathlib import Path
import re
import runpy
import struct
import subprocess

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
dictionary = runpy.run_path(str(HERE.parent / 'RE-012-i3911-b-lz4-dictionary/verify.py'))
support = dictionary['support']
Image, bp = support['Image'], support['bp']
require = bp.require
NODE = ROOT / 'artifacts/node/115/hl-node'
NATIVE = (0x5ab2e60, 0x5ab6ce0, 0x5ab5be0)


def disassemble(path, start, end):
    lines = subprocess.check_output([
        'objdump', '-d', '-Mintel', '--no-show-raw-insn',
        f'--start-address={start}', f'--stop-address={end}', str(path)
    ], text=True)
    ops = {}
    for line in lines.splitlines():
        match = re.match(r'^\s*([0-9a-f]+):\s+(.*)', line)
        if match:
            addr, asm = match.groups()
            ops[int(addr, 16)] = ' '.join(asm.partition(' <')[0].split())
    return ops


def check(ops, entry, timed, body, default, prior=False):
    addresses = list(ops)
    def block(pc, n):
        i = addresses.index(pc)
        return [ops[a] for a in addresses[i:i+n]]

    start, = [a for a, op in ops.items() if op == 'cmp BYTE PTR [rsi],0x0' and entry <= a]
    branch = block(start, 9)
    require(branch[1].startswith('je ') and branch[8].startswith('jmp '), 'selector branches')
    auto, raw = (int(branch[i].split()[1], 16) for i in [1, 8])
    require(branch[2:5] == ['mov QWORD PTR [rbx+0x7a8],rdx',
                            'mov QWORD PTR [rbx+0x7b0],rcx',
                            'mov QWORD PTR [rbx+0x7b8],rax'], 'raw inputs')
    value = 'movabs rsi,0x404e000000000000'
    stores = ['mov QWORD PTR [rbx+0x7c0],0x0']
    if prior:
        stores.extend([value, 'mov QWORD PTR [rbx+0x7c8],rsi'])
    stores.extend(['mov QWORD PTR [rbx+0x7d0],rdx', 'mov QWORD PTR [rbx+0x7d8],rcx',
                   'mov QWORD PTR [rbx+0x7e0],rax', 'mov WORD PTR [rbx+0xaa0],0x0',
                   'lea r15,[rbx+0x7c0]', 'mov rdi,r15'])
    raw_ops = block(raw, len(stores)+2)
    require(raw_ops[:-2] == stores and raw_ops[-1] == f'call {body:x}', 'raw initialization')
    automatic = block(auto, 10)
    require(automatic[:8] == [
        'mov QWORD PTR [rbx+0x7a8],0x0', value, 'mov QWORD PTR [rbx+0x7b0],rsi',
        'mov QWORD PTR [rbx+0x7b8],rdx', 'mov QWORD PTR [rbx+0x7c0],rcx',
        'mov QWORD PTR [rbx+0x7c8],rax', 'mov BYTE PTR [rbx+0xab8],0x0',
        'lea rdi,[rbx+0x7a8]'] and automatic[-1] == f'call {timed:x}', 'policy initialization')
    for arm in [raw_ops, automatic]:
        require(arm[-2] in ('mov rsi,QWORD PTR [rsp+0x30]', 'mov rsi,QWORD PTR [rsp+0x38]'),
                'unexpected store before call')
    require(ops[timed + 126] == f'call {body:x}', 'policy body')
    gate, = [a for a, op in ops.items() if op == 'cmp BYTE PTR [rbx+0x30],0x0' and
             a > body and ops.get(a-5) == 'movsd xmm0,QWORD PTR [rbx+0x38]']
    require(ops[gate+4] == f'jne {gate+14:x}' and
            ops[gate+6].startswith('movsd xmm0,QWORD PTR [rip+'), 'explicit bypass')
    literal = int(ops[gate+6].split('# ')[1], 16)
    require(default(literal) == 20.0, 'default seconds')
    return dict(selector=hex(start), raw=hex(raw), raw_payload=60 if prior else None,
                automatic=hex(auto), automatic_payload=60, timed=hex(timed),
                body=hex(body), gate=hex(gate), default_address=hex(literal), seconds=20)


def inspect(path):
    im = Image(path)
    if path == NODE:
        require(bp.digest(im.data) == support['SHA'], 'target digest')
        entries = NATIVE
    else:
        symbols = support['elf']['symtab'](im.data, im.secs)
        entries = []
        for fragment in ('Client5write28_', '11write_timed28_', '10write_body28_'):
            (addr, size), = [(a, s) for n, k, _, a, s in symbols if k == 2 and fragment in n]
            require(im.fdes[addr]['end'] == addr + size, 'symbol and unwind extent')
            entries.append(addr)
    ops, bodies = {}, []
    for a in entries:
        end = im.fdes[a]['end']
        ops.update(disassemble(path, a, end))
        bodies.append(dict(start=hex(a), size=end-a, sha256=bp.digest(im.read(a, end-a))))
    return im, ops, entries, bodies


def measure(path, prior=False):
    im, ops, entries, bodies = inspect(path)
    result = check(ops, *entries, lambda a: struct.unpack('<d', im.read(a, 8))[0], prior)
    return dict(bodies=bodies, paths=result)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('binary', type=Path)
    parser.add_argument('--prior', action='store_true')
    args = parser.parse_args()
    print(json.dumps(dict(target_sha256=support['SHA'], target=measure(NODE),
                          rebuilt=measure(args.binary, args.prior),
                          allocation=dictionary['rebuilt'](args.binary), credited_bytes=0), indent=2, sort_keys=True))
