"""Node #115 digest insert, equal extent with list-ilp. No code identity claim."""
import argparse
from collections import Counter
import json
import os
import re
from pathlib import Path
import shutil
import subprocess
import tempfile

from check_insert import (BINDINGS, HERE, ROOT, SOURCE, VA, bind, decode, digest, lsda,
                          rejected, require, rules, transfer, x86)


def compile_one(path):
    shutil.copytree(SOURCE/'src', path/'src')
    for f in ('Cargo.toml', 'Cargo.lock'):
        shutil.copy(SOURCE/f, path/f)
    main = path/'src/main.rs'
    main.write_text(main.read_text().replace('layouts! {', 'layouts! {\n    a32_unit: [u8;32] => ();'))
    env = dict(os.environ, RUSTFLAGS='-Csymbol-mangling-version=v0', CARGO_BUILD_JOBS='4')
    subprocess.run(['cargo', '+1.95.0', 'rustc', '--offline', '--locked', '--release', '--target',
                    rules.TRIPLE, '--', '-Csave-temps', '-Cllvm-args=-pre-RA-sched=list-ilp'],
                   cwd=path, env=env, check=True)
    (name, result), = [(name, item) for name, item in rules.functions(path/'target').items()
                       if '5L1MapAhj20_uE6insert' in name]
    return name, result


# No address range here is a mask. Compare exact instruction encodings
# in each group, then check the dependencies of the changed ordering.
GROUPS = ((0x42, 0x52), (0x57, 0x8f), (0x9b, 0xb3), (0xc8, 0xd7),
          (0xd7, 0xf5), (0x11a, 0x12d), (0x178, 0x18f), (0x220, 0x227),
          (0x3c9, 0x3dc))
ENTRY = ((0x277, 0x28d), (0x297, 0x2d3))


def block(code, lo, hi):
    require(lo in code and hi in code, 'group boundary')
    return [i for pc, i in code.items() if lo <= pc < hi]


def describe(items):
    return [[i.address, i.bytes.hex(), i.mnemonic, i.op_str] for i in items]


def disjoint(items, lo):
    if lo == 0x220:
        require(sorted((i.mnemonic, i.op_str) for i in items) == [('add', 'r13, 0x20'), ('inc', 'r12')],
                'counter increments')
        return
    # One base per group. Either disjoint stores, or independent loads.
    seen = set()
    regs = set()
    base = None
    zero = False
    for i in items:
        if i.mnemonic == 'xorps':
            require(lo == 0x178 and i.op_str == 'xmm0, xmm0', 'zero')
            zero = True
            continue
        require(i.mnemonic in ('mov', 'movups'), 'ordinary move')
        dst, src = i.operands
        load = lo == 0xc8
        mem, other = (src, dst) if load else (dst, src)
        require(mem.type == x86.X86_OP_MEM and not mem.mem.index and not mem.mem.segment
                and mem.mem.base and other.type in (x86.X86_OP_REG, x86.X86_OP_IMM), 'memory operand')
        if base is None:
            base = mem.mem.base
        require(mem.mem.base == base, 'different bases')
        offsets = set(range(mem.mem.disp, mem.mem.disp+mem.size))
        require(not (seen & offsets), 'overlapping slots')
        seen.update(offsets)
        if load:
            require(other.type == x86.X86_OP_REG and other.size == 8 and other.reg != base
                    and other.reg not in regs, 'load dependency')
            regs.add(other.reg)
        elif other.type == x86.X86_OP_REG and other.reg == x86.X86_REG_XMM0:
            require(zero, 'vector use before zero')


def compare_code(target, source, rows):
    require(len(target) == len(source) == 996, 'extent')
    a, b = decode(target), decode(source)
    require(len(a) == len(b) == 219, 'instruction count')
    require([r['offset'] for r in rows] == list(BINDINGS), 'field offsets')
    groups = []
    for lo, hi in GROUPS:
        left, right = block(a, lo, hi), block(b, lo, hi)
        require(Counter(bytes(i.bytes) for i in left) == Counter(bytes(i.bytes) for i in right),
                'instruction multiset')
        disjoint(left, lo)
        disjoint(right, lo)
        groups.append(dict(start=lo, end=hi, node=describe(left), probe=describe(right)))
    require((a[0x227].mnemonic, a[0x227].op_str) == ('cmp', 'al, 1'), 'flag replacement')
    branches = []
    fields = []
    for pc, i in a.items():
        if i.mnemonic.startswith('j'):
            dst = i.operands[0].imm
            require(dst in a and dst in b and not any(lo < dst < hi for lo, hi in GROUPS)
                    and (not any(lo <= dst < hi for lo, hi in ENTRY) or dst == 0x2a5),
                    'branch into schedule')
            require(pc in b and i.bytes == b[pc].bytes, 'branch drift')
            branches.append([pc, i.mnemonic, dst])
        if any(lo <= pc < hi for lo, hi in GROUPS+ENTRY):
            continue
        require(pc in b, 'unaligned instruction')
        off = pc+i.size-4
        if off in BINDINGS:
            require(i.bytes[:-4] == b[pc].bytes[:-4] and b[pc].bytes[-4:] == bytes(4), 'RELA instruction')
            fields.append(off)
        else:
            require(i.bytes == b[pc].bytes, 'ordinary instruction')
    require(fields == list(BINDINGS) and len(branches) == 24, 'coverage')
    # Check a single consistent exchange in the entry construction only.
    swap = {'rax': 'rsi', 'rsi': 'rax', 'eax': 'esi', 'esi': 'eax'}
    for lo, hi in [(0x277, 0x28b), (0x297, 0x2a5), (0x2a5, 0x2ab), (0x2ab, 0x2d3)]:
        left = Counter((i.mnemonic, i.op_str) for i in block(a, lo, hi))
        right = Counter((i.mnemonic, re.sub(r'\b(?:rax|rsi|eax|esi)\b', lambda m: swap[m[0]], i.op_str))
                        for i in block(b, lo, hi))
        require(left == right, 'unexpected scratch substitution')
    paths = {}
    for start in (0x270, 0x273, 0x297):
        left = transfer(a, start, 0x2d3)
        require(left == transfer(b, start, 0x2d3), 'entry values')
        paths[hex(start)] = left
    # RAX and RSI exchange roles in both arms. Check their overwrite
    # before any possible read on either successor of the tag test.
    for code in (a, b):
        require(code[0x2d3].op_str == 'rcx, rcx' and code[0x2d6].mnemonic == 'je'
                and code[0x2d6].operands[0].imm == 0x367, 'entry fork')
        for start in (0x2dc, 0x367):
            live = {'rax', 'rsi'}
            while live:
                i = code[start]
                require(i.mnemonic in ('mov', 'lea'), 'unexpected frontier')
                read, written = i.regs_access()
                require(live.isdisjoint(i.reg_name(r) for r in read), 'live scratch')
                require(i.operands[0].size == 8, 'partial kill')
                live.difference_update(i.reg_name(r) for r in written)
                start += i.size
    return dict(groups=groups, branches=branches, paths=paths,
                node_entry=describe(block(a, 0x270, 0x2d6)), probe_entry=describe(block(b, 0x270, 0x2d6)))


def inspect(t, name, result):
    source, rows, table = result
    target = t.body(VA)
    fields = bind(t, target, rows)
    require(table == t.read(t.fdes[VA]['lsda'], 24), 'LSDA')
    report = compare_code(target, source, rows)
    mask = {i+j for i in BINDINGS for j in range(4)}
    diffs = [i for i in range(996) if target[i] != source[i]]
    other = sorted(set(diffs)-mask)
    require((len(diffs), len(other)) == (237, 196), 'byte counts')
    return source, dict(target_sha256=digest(t.data), target_body=digest(target), fde=t.fdes[VA],
                        symbol=name, compiler_body=digest(source), raw_difference_offsets=diffs,
                        non_relocation_difference_offsets=other, fields=fields, exception=lsda(table, 996),
                        **report)


def controls(t, name, result):
    source, rows, table = result
    target = t.body(VA)
    for k in range(len(rows)):
        rejected(compare_code, target, source, rows[:k]+rows[k+1:])
        bad = bytearray(target)
        bad[rows[k]['offset']] ^= 1
        rejected(bind, t, bytes(bad), rows)
    rejected(compare_code, target, source[:-1], rows)
    rejected(inspect, t, name, (source, rows, bytes([table[0]^1])+table[1:]))
    code = decode(source)
    changed = []
    for lo, hi in GROUPS:
        for i in block(code, lo, hi):
            bad = bytearray(source)
            bad[i.address+i.size-1] ^= 1
            rejected(compare_code, target, bytes(bad), rows)
            changed.append(i.address)
    for i in code.values():
        if i.mnemonic.startswith('j'):
            off = i.imm_offset
        elif any(lo <= i.address < hi for lo, hi in ENTRY) and i.disp_size:
            off = i.disp_offset
        else:
            continue
        bad = bytearray(source)
        bad[i.address+off] ^= 1
        rejected(compare_code, target, bytes(bad), rows)
        changed.append(i.address)
    return changed


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    t = rules.Target()
    print('RE-010 #3917 node #115', digest(t.data))
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as tmp:
        runs = []
        for tag in ('a', 'b'):
            name, result = compile_one(Path(tmp)/tag)
            body, record = inspect(t, name, result)
            record['changed_instructions'] = controls(t, name, result)
            runs.append((body, record))
        require(runs[0] == runs[1], 'build drift')
    for file, data in [('schedule.bin', body), ('schedule.json', (json.dumps(record, indent=1, sort_keys=True)+'\n').encode())]:
        if args.write:
            (HERE/file).write_bytes(data)
        require((HERE/file).read_bytes() == data, file)
    print('0x3cdf6b0 two identical builds, 996 bytes and 219 instructions each.')
    print('759/996 equal raw, 756/952 outside 11 RELA. Mismatch, no credit.')
    print('24 branches, 9 reordered groups, 3 entry paths, same 24-byte LSDA.')
    print('Rejected', len(record['changed_instructions']), 'instruction changes, 11 omitted and 11 redirected fields,')
    print('a truncation and an exception table change.')


if __name__ == '__main__':
    main()
