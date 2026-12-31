"""Compare the whole poll and check the unprofiled registration route offline."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
import unwind_compare_115 as u

START = 0x5a7d380
DECODER = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def instructions(body, start):
    rows = list(DECODER.disasm_lite(body, start))
    require(sum(r[1] for r in rows) == len(body), 'incomplete decode')
    return {a: (m + ' ' + op).strip() for a, _, m, op in rows}


def compiled(path):
    obj = u.Object(path.read_bytes())
    match, = [row for row in obj.functions() if any('4node7forward28' in n for n in row[0])]
    names, sec, off, size = match
    body, _ = obj.body(sec, off, size)
    refs = []
    for pos, (kind, idx, addend) in sorted(obj.relocations(sec).items()):
        if off <= pos < off + size:
            text, _, index, _, _ = obj.syms[idx]
            name = obj.text(text) or obj.section_name(index)
            refs.append((pos - off, kind, name.split('17h')[0], addend))
    return body, refs


def route(worker, wrapper, store):
    # The wrapper's profiling flag is zero. Follow its tail jump and
    # the uncontended lock path, treating time measurements as opaque.
    def span(rows, lo, hi, expected):
        ops = [op for pc, op in rows.items() if lo <= pc < hi]
        require(lo in rows and hi in rows and ops == expected, f'route at {lo:#x}')

    span(worker, 0x5a7d751, 0x5a7d760, [
        'mov rdi, qword ptr [r15 + 0x20]',
        'lea rax, [rdi + 0x10]',
        'lea rbx, [r15 + 0xc8]',
    ])
    span(worker, 0x5a7d781, 0x5a7d7ad, [
        'add rdi, 0x38',
        'mov qword ptr [rsp + 0x150], rax',
        'lea rax, [rsp + 0x230]',
        'mov qword ptr [rsp + 0x158], rax',
        'mov qword ptr [rsp + 0x160], rbx',
        'mov qword ptr [rsp + 0x168], r14',
    ])
    span(worker, 0x5a7d7b4, 0x5a7d7d7, [
        'lea rsi, [rsp + 0x150]',
        'xor edx, edx',
        'call 0x4f1e2d0',
        'mov rax, qword ptr [rbx]',
        'inc rax',
        'mov rcx, 0xffffffffffffffff',
        'cmovne rcx, rax',
        'mov qword ptr [rbx], rcx',
    ])
    span(wrapper, 0x4f1e2d0, 0x4f1e2ef, [
        'push rbp',
        'push r15',
        'push r14',
        'push r13',
        'push r12',
        'push rbx',
        'sub rsp, 0x188',
        'mov qword ptr [rsp + 0xd0], rdi',
        'cmp byte ptr [rdi + 0x20], 0',
        'je 0x4f1e345',
    ])
    span(wrapper, 0x4f1e345, 0x4f1e35e, [
        'mov rdi, rsi',
        'add rsp, 0x188',
        'pop rbx',
        'pop r12',
        'pop r13',
        'pop r14',
        'pop r15',
        'pop rbp',
        'jmp 0x4fbb4c0',
    ])
    span(store, 0x4fbb4ce, 0x4fbb4e1, [
        'mov rbx, qword ptr [rdi]',
        'mov r15, qword ptr [rdi + 8]',
        'mov rax, qword ptr [rdi + 0x10]',
        'mov rax, qword ptr [rax]',
        'mov qword ptr [rsp + 0x28], rax',
    ])
    span(store, 0x4fbb4f1, 0x4fbb4ff, [
        'mov cl, 1',
        'xor eax, eax',
        'lock cmpxchg byte ptr [rbx], cl',
        'jne 0x4fbb5c2',
    ])
    span(store, 0x4fbb535, 0x4fbb565, [
        'cmp qword ptr [rbx + 0x20], 0xf423f',
        'ja 0x4fbb565',
        'lea rdi, [rbx + 8]',
        'movups xmm0, xmmword ptr [r15]',
        'movups xmm1, xmmword ptr [r15 + 0x10]',
        'movaps xmmword ptr [rsp + 0x40], xmm1',
        'movaps xmmword ptr [rsp + 0x30], xmm0',
        'lea rsi, [rsp + 0x30]',
        'mov rdx, qword ptr [rsp + 0x28]',
        'call 0x4ef8240',
    ])
    require(store[0x4fbb569] == 'lock cmpxchg byte ptr [rbx], cl', 'release or sample')
    require(store[0x4fbb59f] == 'cmp byte ptr [rbx + 0x2f0], 1', 'release or sample')


def check_target():
    target = u.load_target()
    traces = []
    for address, size, count in [(START, 2395, 483), (0x4f1e2d0, 2353, 457), (0x4fbb4c0, 362, 98)]:
        require(target.frame(address)['range'] == size, 'wrong FDE')
        rows = instructions(target.body(address, size), address)
        require(len(rows) == count, 'instruction count')
        traces.append(rows)
    route(*traces)
    return target.body(START, 2395), traces


def landmarks(rows):
    # In instruction order, not an assertion that every path executes them.
    result = []
    for pc, op in rows.items():
        if op.startswith('movsxd ') and '*4]' in op:
            result.append(('switch', pc))
        if op.startswith('lock sub ') and ' + 0x1c0], 2' in op:
            result.append(('receive', pc))
        if op.startswith('lock cmpxchg '):
            for offset, name in [('0x1c0', 'reserve'), ('0x110', 'claim')]:
                if ' + ' + offset + ']' in op:
                    result.append((name, pc))
        if op.startswith('xchg ') and ' + 0x110]' in op:
            result.append(('release', pc))
        if op.startswith('call qword ptr [') and ' + 8]' in op:
            result.append(('wake', pc))
        if op == 'mov ecx, 0x42c1d80':
            result.append(('70ms', pc))
    return result


def events(rows):
    result = landmarks(rows)
    send = ['reserve', 'claim', 'release', 'wake']
    expected = ['switch'] * 3 + ['receive'] + send + ['70ms'] + send
    require([name for name, _ in result] == expected, 'queue or delay order')
    return [hex(pc) for _, pc in result]


# ELF relocation field offsets in the compiled poll. Never applied to the node.
CALLS = {
    0x2a3: (9, 'Utc3now'),
    0x393: (9, 'Hasher$GT$6update'),
    0x3b4: (9, 'memcpy'),
    0x3ca: (9, 'Hasher$GT$8finalize'),
    0x44a: (4, '4node8register'),
    0x4d0: (4, '10find_block'),
    0x584: (9, '22overflowing_add_signed'),
    0x5f6: (9, '8add_days'),
    0x6a0: (4, '10find_block'),
}


def roles(refs):
    table = {pos: (kind, symbol, addend) for pos, kind, symbol, addend in refs}
    result = {}
    for pos, (kind, role) in CALLS.items():
        k, symbol, addend = table[pos]
        require(k == kind and addend == -4 and symbol.endswith(role), role)
        result[hex(pos)] = symbol
    return result


def compare(source):
    target, (poll, _, _) = check_target()
    require(len(source) == 2514 and len(target) == 2395, 'whole poll sizes')
    rows = instructions(source, 0)
    require([op for pc, op in rows.items() if 0x44e <= pc < 0x462] == [
        'mov rax, qword ptr [r14]', 'inc rax', 'mov rcx, 0xffffffffffffffff',
        'cmovne rcx, rax', 'mov qword ptr [r14], rcx'], 'source saturation')
    require(rows[0x41b] == 'lea r14, [rbp + 0xc8]' and
            rows[0x434] == 'mov qword ptr [rsp + 0x80], r14', 'source sequence field')
    return {
        'source_sha256': digest(source), 'target_sha256': digest(target),
        'source_bytes': len(source), 'target_bytes': len(target),
        'source_landmarks': events(rows), 'target_landmarks': events(poll),
        'comparison': 'extent-mismatch',
    }


def verify(source, records):
    require(compare(source) == records['comparison'], 'body or evidence changed')
    window, = json.loads((HERE / 'windows.json').read_text())['windows']
    require((window['start'], window['end']) == (START, START + 2395), 'target extent')
    require(window['target_body_sha256'] == records['comparison']['target_sha256'], 'target hash')
    require(window['source']['length'] == len(source) and
            window['source']['body_sha256'] == digest(source), 'source record')
    require(window['comparison_mode'] == 'extent-mismatch' and
            window['relocations'] is None, 'no placement')


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--rebuild', action='store_true', help='recompile and run synthetic tests')
    args = ap.parse_args()
    source = (HERE / 'object.bin').read_bytes()
    records = json.loads((HERE / 'records.json').read_text())
    verify(source, records)
    if args.rebuild:
        with tempfile.TemporaryDirectory() as folder:
            subprocess.run(['bash', str(HERE / 'build.sh'), folder], cwd=ROOT, check=True)
            obj, = Path(folder).glob('main.node*.rcgu.o.rcgu.o')
            body, refs = compiled(obj)
            require(source == body, 'rebuilt poll differs')
            require(records['calls'] == roles(refs), 'rebuilt call targets differ')
    print('Sequence worker 2514 vs 2395, unprofiled bounded insert, no aligned credit')


if __name__ == '__main__':
    main()
