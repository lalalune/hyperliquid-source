"""Static RPC reader comparison for #115. No relocation masks or byte credit."""
import argparse
import json
from pathlib import Path
import re
import runpy
import struct

HERE = Path(__file__).resolve().parent
prior = runpy.run_path(str(HERE.parent / 'RE-012-i3911-b-raw-timeout/verify.py'))
NODE, Image, disassemble = prior['NODE'], prior['Image'], prior['disassemble']
SHA, elf = prior['support']['SHA'], prior['support']['elf']
require, digest = prior['require'], prior['bp'].digest
START = 0x5ab4390
ALERT = b'\xc0\x0b @@ [desc: \xc0\x0a] @ [len: \xc0\x0e] @ [max_len: \xc0\x01]\0'
MESSAGE = b'tcp read bytes over limit'


def ref(op):
    return int(op.split('# ')[1], 16)


def literal(read, addr, expected):
    require(read(addr, len(expected)) == expected, 'literal mismatch')
    return hex(addr)


def check(ops, read, slots, symbols=None, handler=None):
    """Check selected branches independently on each side, before comparing records."""
    native = symbols is None
    pcs = list(ops)
    code = list(ops.values())
    i = code.index('cmp QWORD PTR [rbx+0x28],r14')
    require(code[i-2:i] == ['mov r14d,r14d', 'mov QWORD PTR [rbx+0x58],r14'],
            'length spill')
    require(code[i+1].startswith('jae '), 'unsigned admission')
    admitted = int(code[i+1].split()[1], 16)
    j = pcs.index(admitted)
    require(code[j:j+2] == ['cmp bpl,0x1', 'sete BYTE PTR [rbx+0x50]'], 'codec selector')
    diagnostics = code[i+2:j]
    for field in ('0x58', '0x28', '0x30'):
        require(any(op.startswith('lea ') and op.endswith(f',[rbx+{field}]')
                    for op in diagnostics), 'missing diagnostic input')
    calls = [pc for pc in pcs[i+2:j] if ops[pc].startswith('call ')]
    alert = calls[0]
    message = ref(next(op for op in diagnostics if op.startswith('lea ') and '# ' in op))
    if native:
        require(calls == [0x5ab4cec, 0x5ab4d69, 0x5ab4d90], 'diagnostic order')
        require(ref(ops[alert]) == 0x64e0b18 and slots[0x64e0b18] == 0x150b310,
                'critical handler')
        site = ref(ops[0x5ab4cd5])
        require(struct.unpack('<QII', read(site+8, 16)) == (25, 35, 13), 'source coordinate')
        literal(read, slots[site], b'net_utils/src/tcp/read.rs')
        template = ref(ops[0x5ab4cce])
        literal(read, ref(ops[0x5ab4cf2]), b'tcp::read_bytes over limit')
        literal(read, ref(ops[0x5ab4d52]), b'\xc0\x0a @@ [len: \xc0\x0e] @ [max_len: \xc0\x01]\0')
        require(slots[ref(ops[calls[1]])] == 0x141e3a0 and ops[calls[2]] == 'call 4ece230',
                'error calls')
    else:
        require(len(calls) == 2 and 'heap_poll5alert' in symbols[int(ops[alert][5:], 16)],
                'driver callback')
        template = ref(next(iter(handler.values())))
        require('anyhow' in symbols[int(ops[calls[1]][5:], 16)], 'typed error')

    k = code.index('cmp BYTE PTR [rbx+0x50],0x0', j)
    require(code[k+1].startswith('je '), 'plain bypass')
    plain = int(code[k+1].split()[1], 16)
    require(ops[plain] == 'mov BYTE PTR [rbx+0x49],0x0', 'plain return')
    require(code[k+6:k+9] == ['mov rcx,QWORD PTR [rbx+0x28]',
                              'mov rsi,QWORD PTR [rbx+0x68]',
                              'mov rdx,QWORD PTR [rbx+0x70]'], 'decoder arguments')
    edges = [pc for pc in pcs[k:] if ops[pc].startswith('call ')]
    # The target frees the input on the error arm before the plain return.
    clock, decoder = edges[:2]
    stop, elapsed, observer = [pc for pc in edges if pc > plain][:3]
    require(code[k+2] == 'mov edi,0x1' and ops[clock] == ops[stop] and
            code[pcs.index(stop)-1] == 'mov edi,0x1', 'clock pair')
    codec_slot, counter_slot = ref(ops[decoder]), ref(ops[observer])
    if native:
        require((codec_slot, slots[codec_slot], counter_slot, slots[counter_slot]) ==
                (0x64e7790, 0x477f8c0, 0x64e7798, 0x47855c0), 'codec bindings')
        require(ops[clock] == 'call 5c842e0' and ops[elapsed] == 'call 5c84210', 'clock calls')
    else:
        require('12decode_block' in symbols[slots[codec_slot]] and
                '11Compression6record' in symbols[slots[counter_slot]], 'Rust codec bindings')
        require('Timespec3now' in symbols[int(ops[clock][5:], 16)] and
                'sub_timespec' in symbols[int(ops[elapsed][5:], 16)], 'Rust clock calls')
    return dict(compare=hex(pcs[i]), admitted=hex(admitted), alert=hex(alert),
                message=literal(read, message, MESSAGE), template=literal(read, template, ALERT),
                plain=hex(plain), clock_pair=[hex(clock), hex(stop)], decode=hex(decoder),
                elapsed=hex(elapsed), record=hex(observer))


def dispatch(ops, read):
    # The outer poll suspends on the timed header, plain header or body.
    # Each nested future has one suspend state. Tables are signed relative i32s.
    pcs, code = list(ops), list(ops.values())
    tables = {}
    for j, op in enumerate(code):
        if op != 'jmp rax':
            continue
        chunk = code[j-6:j]
        select, = [line for line in chunk if line.startswith('movzx eax,BYTE PTR [')]
        field = select.split('+')[1][:-1]
        idx = chunk.index('movsxd rax,DWORD PTR [rcx+rax*4]')
        require(chunk[idx+1] == 'add rax,rcx' and chunk[idx-1].startswith('lea rcx,[rip+'),
                'jump table indexing')
        va = ref(chunk[idx-1])
        count = 6 if field == '0x48' else 4
        raw = read(va, count*4)
        targets = [va+d for d, in struct.iter_unpack('<i', raw)]
        require(all(a in ops for a in targets) and len(set(targets)) == count, 'table targets')
        require(field not in tables, 'duplicate state field')
        tables[field] = dict(jump=hex(pcs[j]), base=hex(va), sha256=digest(raw),
                             destinations=list(map(hex, targets)))
    require(set(tables) == {'0x48', '0xa5', '0x230', '0x228', '0x22a', '0x222', '0x21d'},
            'dispatch fields')
    for dest, key in zip(tables['0x48']['destinations'][3:], ('0x228', '0xa5', '0x230')):
        start = pcs.index(int(dest, 16))
        end = pcs.index(int(tables[key]['jump'], 16))
        require(0 < end-start <= 7 and f'movzx eax,BYTE PTR [rbx+{key}]' in code[start:end],
                'resume path')
    return tables


def references(label, image, ops, symbols):
    for pc, op in ops.items():
        dest = None
        if '# ' in op:
            dest = ref(op)
        elif re.fullmatch('call [0-9a-f]+', op):
            dest = int(op[5:], 16)
        elif not (op.startswith('call ') or 'fs:' in op or op == 'jmp rax'):
            continue
        slot = image.slots.get(dest)
        if op == 'call r15':
            # Both copies of each timeout frame use the same loaded memcpy pointer.
            load = next(x for a, x in reversed(ops.items()) if a < pc and x.startswith('mov r15,'))
            dest = ref(load)
            slot = image.slots[dest]
            require(slot == 'memcpy', 'indirect copy')
        role = symbols.get(slot or dest, '')
        if op == 'call QWORD PTR [rax]':
            role = 'dynamic slot zero (unresolved)'
        yield '\t'.join([label, hex(pc), op, hex(dest) if dest else '-',
                        hex(slot) if isinstance(slot, int) else slot or '-', role or '-'])


def inspect(path):
    im = Image(path)
    native = path == NODE
    symbols = {}
    if native:
        require(len(im.data) == 105896032 and digest(im.data) == SHA, 'node #115')
        start = START
        require(im.fdes[start]['end'] == 0x5ab5b4d, 'RPC FDE')
        caller = disassemble(path, 0x59f850c, 0x59f8525)
        require(caller[0x59f8520] == 'call 5ab4390', 'RPC caller')
        handler = None
    else:
        rows = elf['symtab'](im.data, im.secs)
        symbols = {a: n for n, k, _, a, size in rows if k == 2 and size}

        def function(fragment):
            (va, length), = [(a, size) for n, k, _, a, size in rows if k == 2 and fragment in n
                             and 'drop_in_place' not in n]
            require(im.fdes[va]['end'] == va + length, 'Rust FDE')
            return va, va + length

        start, _ = function('10read_bytes28_')
        caller = disassemble(path, *function('24read_response_with_alert28_'))
        handler = disassemble(path, *function('heap_poll5alert'))
    site, = [a for a, op in caller.items() if op == f'call {start:x}']
    end = im.fdes[start]['end']
    body = im.read(start, end-start)
    ops = disassemble(path, start, end)
    paths = check(ops, im.read, im.slots, None if native else symbols, handler)
    record = dict(caller=hex(site), start=hex(start), end=hex(end), size=len(body),
                  sha256=digest(body), instructions=len(ops),
                  stack=next(op for op in ops.values() if op.startswith('sub rsp,')),
                  calls=sum(op.startswith('call ') for op in ops.values()), paths=paths,
                  dispatch=dispatch(ops, im.read))
    return record, body, list(references('target' if native else 'rust', im, ops, symbols))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('binary', type=Path)
    parser.add_argument('out', type=Path)
    args = parser.parse_args()
    target, _, a = inspect(NODE)
    rust, data, b = inspect(args.binary)
    report = dict(target_sha256=SHA, target=target, rebuilt=rust, credited_bytes=0)
    (args.out / 'records.json').write_text(json.dumps(report, indent=2) + '\n', encoding="utf-8")
    (args.out / 'rebuilt.hex').write_text(data.hex() + '\n', encoding="utf-8")
    header = 'image\tpc\tinstruction\treferent\tresolved_slot\tsymbol'
    (args.out / 'edges.tsv').write_text('\n'.join([header, *a, *b]) + '\n', encoding="utf-8")
