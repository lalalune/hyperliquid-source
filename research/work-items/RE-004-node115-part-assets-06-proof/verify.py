"""Offline RE-004 caller comparison. Only independently built Rust runs natively."""
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import platform
import subprocess
import sys
import tempfile

import capstone
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
OLD = HERE.parent / 'RE-001-mixed-tuple-threshold-115'
sys.path.insert(0, str(OLD))
import native

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
LEAF = 0x55ff9e0
# Caller FDE, entry to slice, call, epilogue, excluded fallthroughs
SLICES = [
    (0x57c9f60, 0x57ca54e, 0x57ca43e, 0x57ca47b, 0x57ca0c6, {0x57ca443}),
    (0x57ca550, 0x57caa3a, 0x57ca874, 0x57ca990, 0x57ca591, {0x57ca88c, 0x57ca8f4}),
]
CS = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
CS.detail = True


def decode(im, lo, hi, change=None):
    assert im.view.fde(lo) == (lo, hi)
    data = bytearray(im.view.read(lo, hi - lo))
    if change:
        addr, before, after = change
        assert after != before, "no-op mutation"
        assert data[addr-lo] == before
        data[addr-lo] = after
    code = {i.address: i for i in CS.disasm(bytes(data), lo)}
    assert sum(i.size for i in code.values()) == hi - lo
    if not change:
        print('FDE', hex(lo), hex(hi), len(data), sha256(data).hexdigest())
    return code


def dump(i):
    print(f'{i.address:x} {i.bytes.hex():20} {i.mnemonic} {i.op_str}'.rstrip())


def walk(code, spec, args, classify, visited):
    _, _, pc, site, epilogue, exits = spec
    # Symbols stand for disjoint object and output pointers.
    regs = {'rbx': 'object', 'r14': args[1]}
    stack = {0x10: 'object', 0x18: 'out', 0x90: args[1]}
    if args[0] == 0:
        regs['rax'] = args[2]
    out = bytearray.fromhex('55aacc')
    written = []
    called = False
    comparison = None
    for _ in range(40):
        if pc in exits:
            assert not called and not written
            break
        i = code[pc]
        visited.add(pc)
        pc += i.size
        op = i.mnemonic
        operands = i.operands

        def read(o):
            if o.type == X86_OP_IMM:
                return o.imm
            if o.type == X86_OP_REG:
                return regs[i.reg_name(o.reg)]
            assert o.type == X86_OP_MEM and o.size == 8
            assert i.reg_name(o.mem.base) == 'rsp' and not o.mem.index
            return stack[o.mem.disp]

        if op in ('mov', 'movabs'):
            dst, src = operands
            value = read(src)
            if dst.type == X86_OP_REG:
                regs[i.reg_name(dst.reg)] = value
            else:
                assert dst.type == X86_OP_MEM and not dst.mem.index
                assert regs[i.reg_name(dst.mem.base)] == 'out'
                offset = dst.mem.disp
                assert 0 <= offset <= len(out) - dst.size
                out[offset:offset+dst.size] = value.to_bytes(dst.size, 'little')
                written.extend(range(offset, offset+dst.size))
        elif op == 'shr':
            regs[i.reg_name(operands[0].reg)] >>= read(operands[1])
        elif op == 'cmp':
            comparison = tuple(map(read, operands))
        elif op in ('jae', 'jbe', 'jne', 'jb', 'je', 'jmp'):
            if op == 'jmp':
                assert read(operands[0]) == epilogue
                pc = epilogue
            else:
                a, b = comparison
                if {'jae': a >= b, 'jbe': a <= b, 'jne': a != b,
                    'jb': a < b, 'je': a == b}[op]:
                    pc = read(operands[0])
        elif op == 'call':
            assert i.address == site and read(operands[0]) == LEAF
            assert regs['rdi'] == 'object' and not called
            regs = {'al': classify()}
            comparison = None
            called = True
        elif op == 'add':
            assert i.address == epilogue + 3 and regs['rax'] == 'out'
            assert i.op_str == ('rsp, 0xc8' if args[0] == 0 else 'rsp, 0x98')
        elif op == 'pop':
            assert i.op_str in ('rbx', 'r12', 'r13', 'r14', 'r15', 'rbp')
        elif op == 'ret':
            assert called and regs['rax'] == 'out'
            assert sorted(set(written)) == list(range(len(set(written))))
            break
        else:
            raise ValueError(i)
    else:
        raise ValueError('no exit')
    return f'{len(set(written))} {out.hex()}'


def build_and_run(inputs):
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as tmp:
        lib = Path(tmp)/'libnode115_mixed_tuple_threshold.rlib'
        exe = Path(tmp)/'driver'
        rust = ['rustc', '+1.95.0', '--edition=2021', '-O']
        subprocess.run(rust + ['--crate-type=rlib', '--crate-name=node115_mixed_tuple_threshold',
                               ROOT/'src/node115-mixed-tuple-threshold/lib.rs', '-o', lib], check=True)
        subprocess.run(rust + [HERE/'driver.rs', '--extern', f'node115_mixed_tuple_threshold={lib}',
                               '-o', exe], check=True)
        return subprocess.check_output([exe], input=inputs)


def main(im):
    assert __debug__ and sha256(im.data).hexdigest() == SHA
    print(SHA, platform.machine(), platform.python_version(), 'capstone', capstone.__version__)
    print(subprocess.check_output(['rustc', '+1.95.0', '-V'], text=True).strip())
    leaf = decode(im, LEAF, LEAF+100)
    for i in leaf.values():
        dump(i)
        if i.mnemonic.startswith('j'):
            assert i.operands[0].imm in leaf
    data = (OLD/'inputs.jsonl').read_bytes()
    print('inputs.jsonl', sha256(data).hexdigest())
    rows = [r for r in map(json.loads, data.splitlines()) if r[0] == 0]
    assert len(rows) == 5949
    seen = set()
    answers = {}

    def classify(index):
        if index not in answers:
            result, trace = native.evaluate(im, rows[index])
            seen.update(trace)
            answers[index] = result
        return answers[index]

    low, high, top = 10**10, 5*10**14, 2**64-1
    edges = [[(0, n, m) for m in (10**8, 2**63, top)
              for n in (m-1, m, min(top, m+1), 0, top)],
             [(1, n) for n in (0, low-1, low, low+1, high-1, high, high+1, top)]]
    inputs, wants, controls = [], [], []
    for k, spec in enumerate(SLICES):
        code = decode(im, *spec[:2])
        assert spec[-1] <= code.keys()
        visited = set()
        counts = Counter()
        for index, row in enumerate(rows):
            # Full corpus at equality, plus a boundary matrix for the first rows.
            cases = [(0, top, top) if k == 0 else (1, high)]
            if index < 32:
                cases += sorted(set(edges[k]) - set(cases))
            for args in cases:
                want = walk(code, spec, args, lambda: classify(index), visited)
                counts[want] += 1
                if index < 32:
                    controls.append((k, args, index, len(wants)))
                inputs.append(' '.join(map(str, (*args, *row[1:]))))
                wants.append(want)
        for pc in sorted(visited):
            dump(code[pc])
        assert len(counts) == 4
        print('caller', k, len(visited), 'instructions', sorted(counts.items()))
    assert seen == set(leaf)
    payload = ('\n'.join(inputs)+'\n').encode()
    expected = ('\n'.join(wants)+'\n').encode()
    actual = build_and_run(payload)
    assert actual == expected
    print(len(wants), 'rows, input', sha256(payload).hexdigest(),
          'expected and Rust', sha256(actual).hexdigest(), 'mismatches 0')
    for k, change in [(0, (0x57ca441, 0x76, 0x72)),
                      (1, (0x57ca9b4, 2, 1))]:
        spec = SLICES[k]
        changed = decode(im, *spec[:2], change)
        diffs = 0
        for owner, args, index, n in controls:
            if owner == k:
                got = walk(changed, spec, args, lambda: classify(index), set())
                diffs += got != wants[n]
        assert diffs
        print('mutant', *map(hex, change), 'rejected, differing boundary rows', diffs)


if __name__ == '__main__':
    if not __debug__:
        raise SystemExit('assertions required')
    image = native.Image()
    try:
        main(image)
    finally:
        image.close()
