"""Static analysis of the forwarding closure and independent link, Linux #115."""
import argparse
import json
from pathlib import Path
import re
import runpy
import struct
import subprocess

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
v = runpy.run_path(str(HERE.parent / 'RE-012-i3911-b-blocking-recv/verify.py'))
Image, elf, bp, SHA = v['Image'], v['elf'], v['bp'], v['SHA']
require = bp.require
NODE = ROOT / 'artifacts/node/115/hl-node'
ROUTE, DROP, MESSAGE, INNER = 0x5a35480, 0x5a5ba50, 0x5a4c620, 0x5a4bfb0
TABLE = 0x64b8df8
DISPATCH = 0x939388
ARMS = [0x5a4bff0, 0x5a4c03d, 0x5a4c00f, 0x5a4c103, 0x5a4c04d, 0x5a4c094]
PINS = {
    0x5a35496: 'movabs r12,0x8000000000000005',
    0x5a355e1: 'mov r15,r12',
    0x5a35664: 'call 5818e00',
    0x5a356ad: 'call 5818e00',
    0x5a35720: 'lock sub QWORD PTR [rbx+0x1c0],0x2',
    0x5a35771: 'mov r12,r15',
    0x5a3579a: 'lock sub QWORD PTR [rbx+0x1c0],0x2',
    0x5a357eb: 'mov r12,r15',
    0x5a35aaa: 'lea rax,[r12-0x1]',
    0x5a35aaf: 'cmp rbp,rax',
    0x5a35ab2: 'je 5a35db9',
    0x5a35ac1: 'lock dec QWORD PTR [rax+0x10]',
    0x5a35b05: 'lea rcx,[r12-0x5]',
    0x5a35b0a: 'cmp rbp,rcx',
    0x5a35b0d: 'jne 5a35c20',
    0x5a35b13: 'mov rax,QWORD PTR [rsp+0x88]',
    0x5a35b1b: 'cmp QWORD PTR [rax],rcx',
    0x5a35b1e: 'jne 5a35c20',
    0x5a35b24: 'mov rcx,QWORD PTR [rax+0x8]',
    0x5a35b28: 'lock inc QWORD PTR [rcx]',
    0x5a35b3b: 'mov r14,QWORD PTR [rax+0x50]',
    0x5a35b3f: 'lock inc QWORD PTR [r14+0x10]',
    0x5a35b44: 'mov rbx,QWORD PTR [rax+0x48]',
    0x5a35b52: 'jne 5a35be3',
    0x5a35b71: 'mov QWORD PTR [rsp+0x40],0x0',
    0x5a35b7a: 'mov QWORD PTR [rsp+0x48],rcx',
    0x5a35b8b: 'call 581b0c0',
    0x5a35bde: 'call QWORD PTR [rax+0x8]',
    0x5a35be1: 'jmp 5a35c20',
    0x5a35c03: 'lock dec QWORD PTR [rcx]',
    0x5a35c17: 'lock dec QWORD PTR [r14+0x10]',
    0x5a35c25: 'mov r14,QWORD PTR [rcx+0x78]',
    0x5a35c29: 'lock inc QWORD PTR [r14+0x10]',
    0x5a35c59: 'mov rbx,QWORD PTR [rcx+0x70]',
    0x5a35c72: 'jne 5a35d30',
    0x5a35cd3: 'call 581b6b0',
    0x5a35d26: 'call QWORD PTR [rax+0x8]',
    0x5a35d29: 'jmp 5a354d0',
    0x5a35d6b: 'call 5a4c620',
    0x5a35d70: 'lock dec QWORD PTR [r14+0x10]',
    0x5a35d75: 'jmp 5a354d0',
    0x5a35dbe: 'call 5a5ba50',
    0x5a4c644: 'je 5a4c68b',
    0x5a4c64a: 'je 5a4c66c',
    0x5a4c66c: 'mov rax,QWORD PTR [rdi+0x8]',
    0x5a4c670: 'lock dec QWORD PTR [rax]',
    0x5a4c692: 'call 5a4bfb0',
    0x5a4c697: 'mov esi,0x190',
    0x5a4bfd6: 'cmp rcx,0x5',
    0x5a4bfe7: 'movsxd rcx,DWORD PTR [rdx+rcx*4]',
    0x5a4bfeb: 'add rcx,rdx',
    0x5a4bfee: 'jmp rcx',
    0x5a4bff4: 'lock dec QWORD PTR [rax]',
    0x5a5ba79: 'add rbx,0x70',
    0x5a5ba87: 'jmp 5a56e20',
}


def tables(im):
    require((im.slots[TABLE], im.slots[TABLE+24]) == (DROP, ROUTE), 'closure slots')
    layout = struct.unpack('<QQ', im.read(TABLE+8, 16))
    require(layout == (152, 8) and all(TABLE+k not in im.slots for k in (8, 16)), 'layout')
    arms = [DISPATCH+d for d in struct.unpack('<6i', im.read(DISPATCH, 24))]
    require(arms == ARMS and all(INNER <= a < im.fdes[INNER]['end'] for a in arms), 'drop table')
    require(im.slots[0x64e0518] == 0x5ce91b0, 'register')
    return dict(address=TABLE, drop=DROP, size=layout[0], alignment=layout[1], call=ROUTE,
                inner_table=DISPATCH, arms=arms, shared_drop=im.slots[0x64e4cb8])


def disasm(path, start, end):
    lines = subprocess.check_output(['objdump', '-d', '-Mintel', '-w', '-z',
                                      '--start-address='+hex(start), '--stop-address='+hex(end),
                                      str(path)], text=True).splitlines()
    for line in lines:
        m = re.match(r'^\s*([0-9a-f]+):\s+((?:[0-9a-f]{2}\s+)+)(.*)$', line)
        if m:
            op, _, annotation = m[3].partition('#')
            op = ' '.join(op.partition('<')[0].split())
            yield int(m[1], 16), bytes.fromhex(m[2]), op, int(annotation.split()[0], 16) if annotation else None


def inspect(path, im, start, symbols, instructions):
    end = im.fdes[start]['end']
    code = im.read(start, end-start)
    pos, refs, operations = start, [], []
    for pc, raw, op, addr in disasm(path, start, end):
        require(pos == pc and raw == code[pc-start:pc-start+len(raw)] and '(bad)' not in op,
                'incomplete instruction stream')
        pos += len(raw)
        instructions[pc] = op
        if op.startswith(('lock inc ', 'lock dec ', 'lock cmpxchg ')):
            operations.append([pc, op])
        if 'rip' in op:
            require(addr is not None, 'missing RIP target')
        if op.startswith(('call ', 'jmp ')) and addr is None:
            operand = op.split()[1]
            if re.fullmatch('[a-f0-9]+', operand):
                addr = int(operand, 16)
                if start <= addr < end and op.startswith('jmp '):
                    continue
            else:
                refs.append(dict(pc=pc, instruction=op, dynamic=True))
                continue
        if addr is None:
            continue
        entry = dict(pc=pc, instruction=op, address=addr)
        dest = im.slots.get(addr, addr)
        if addr in im.slots:
            entry['relocated'] = dest
        if dest in symbols:
            entry['symbol'] = symbols[dest]
        if dest in im.fdes:
            entry['end'] = im.fdes[dest]['end']
        refs.append(entry)
    require(pos == end, 'truncated body')
    return dict(start=start, end=end, size=end-start, sha256=bp.digest(code),
                references=refs, atomics=operations, lsda=im.sites(start))


def validate(ops):
    for pc, op in PINS.items():
        require(ops.get(pc) == op, f'wrong instruction at {pc:#x}')


def target():
    im = Image(NODE)
    require(bp.digest(im.data) == SHA and im.fdes[ROUTE]['end'] == 0x5a35f48, 'node #115')
    ops = {}
    bodies = [inspect(NODE, im, a, {}, ops) for a in (ROUTE, DROP, MESSAGE, INNER)]
    validate(ops)
    refs = {r['pc']: r for b in bodies for r in b['references']}
    require(refs[0x5a35699]['address'] == 0x64e0518 and refs[0x5a4bfe0]['address'] == DISPATCH
            and all(refs[pc]['address'] == 0x64e4cb8 for pc in (0x5a35c11, 0x5a4c67f, 0x5a4c009)),
            'indirect edges')
    return dict(sha256=SHA, tables=tables(im), bodies=bodies)


def comparison(path):
    im = Image(path)
    symbols = {a: name for name, kind, _, a, size in elf['symtab'](im.data, im.secs)
               if kind == 2 and size}
    start, = [a for a, name in symbols.items() if 'heap_poll5route17h' in name]
    out = inspect(path, im, start, symbols, {})
    out['symbol'] = symbols[start]
    return out, im.read(start, out['size'])


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('link', type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    node = target()
    local, raw = comparison(args.link)
    for name, data in [('records.json', json.dumps(dict(node=node, rust=local), indent=2, sort_keys=True)),
                       ('linked.hex', raw.hex())]:
        if args.write:
            (HERE / name).write_text(data + '\n')
        else:
            require((HERE / name).read_text() == data + '\n', name + ' differs')
    print('node', node['bodies'][0]['size'], 'Rust', local['size'], 'no registration')
