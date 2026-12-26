"""RE-012 #3927. Compare four complete node #115 FDEs, without executing them."""
import argparse
from collections import defaultdict
import hashlib
import json
from pathlib import Path
import struct
import sys

import capstone as cs
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[2] / 'tools'))
sys.path.insert(0, str(HERE.parent / 'RE-001-node115-function-owners'))
import decode
import unwind_compare_115 as unwind

PAIRS = [(0x2aa59f0, 0x2aa7750, 1206, 263, 50, 7),
         (0x2aa1170, 0x2c8d400, 1042, 203, 41, 4)]


def require(cond, label):
    if not cond:
        raise ValueError(label)


def digest(blob):
    return hashlib.sha256(blob).hexdigest()


def edges(rows, starts):
    refs = defaultdict(list)
    for row in rows:
        for delta, call, to in row[4]:
            if to in starts and to != row[0]:
                refs[to].append([row[0], delta, 'call' if call else 'jmp'])
    return refs


def extract(image, md, start, length, count):
    frame = image.frame(start)
    require(frame['range'] == length, 'FDE range')
    raw = image.body(start, length)
    ins = list(md.disasm(raw, start))
    require(len(ins) == count and sum(i.size for i in ins) == length, 'decode')
    ops = {i.address-start: (i.mnemonic, i.op_str) for i in ins}
    if length == 1206:
        require(ops[5] == ('movzx', 'eax, byte ptr [rdi + 0x162]') and
                ops[12] == ('cmp', 'rax, 7') and ops[16] == ('ja', hex(start + 0xd0)),
                'reader tag and upper bound')
        require(ops[0xc2] == ('lea', 'rdi, [rbx + 0x170]') and
                ops[0xc9] == ('call', '0x2ac07c0') and ops[0xd5] == ('ret', ''),
                'state 7 drop or completed return')
    else:
        require(ops[12] == ('movzx', 'eax, byte ptr [rdi + 0xab4]') and
                ops[0x15] == ('je', hex(start + 0x145)) and ops[0x1b] == ('cmp', 'eax, 3') and
                ops[0x1e] == ('jne', hex(start + 0x20e)), 'startup tag branches')
    fields = []
    for i in ins:
        if i.mnemonic in ('call', 'jmp') and i.operands[0].type == X86_OP_IMM:
            to = i.operands[0].imm
            if start <= to < start + length:
                continue
            require(i.imm_size == 4 and (to in image.fdes or to == 0x63f0a50), 'external rel32')
            off = i.imm_offset
            kind = i.mnemonic
        elif any(op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP for op in i.operands):
            require(i.disp_size == 4 and i.mnemonic in ('call', 'lea'), 'RIP operand')
            off = i.disp_offset
            kind = 'slot' if i.mnemonic == 'call' else 'table'
            to = i.address + i.size + i.disp
        else:
            continue
        offset = i.address - start + off
        require(i.address + i.size == start + offset + 4, 'field at end')
        require(start + offset + 4 + struct.unpack_from('<i', raw, offset)[0] == to, 'target')
        fields.append([offset, kind, to])
    summary = {k: v.hex() if isinstance(v, bytes) else v for k, v in frame.items() if k in unwind.FIELDS}
    return raw, fields, summary, {i.address - start for i in ins}


def targets(image, start, table, boundaries):
    pos = image._offset('.rodata', table)
    result = [table + delta - start for delta in struct.unpack_from('<8i', image.data, pos)]
    require(set(result) <= boundaries, 'case boundary')
    return result


def compare(left, right, fields, other):
    require(len(left) == len(right) and len(fields) == len(other), 'extent')
    last = 0
    for (off, kind, _), (off2, kind2, _) in zip(fields, other, strict=True):
        require((off, kind) == (off2, kind2) and last <= off <= len(left)-4, 'field geometry')
        require(left[last:off] == right[last:off], 'fixed bytes')
        last = off + 4
    require(left[last:] == right[last:], 'fixed bytes')


def replay():
    image = unwind.load_target()
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    refs = edges(decode.load(), {a for row in PAIRS for a in row[:2]})
    sec = image.secs['.rela.dyn']
    data = image.data[sec['offset']:sec['offset']+sec['size']]
    slots = {va: to for va, info, to in struct.iter_unpack('<QQq', data) if info == 8}
    pairs = []
    for a, b, size, count, n, incoming in PAIRS:
        left, x, lframe, starts = extract(image, md, a, size, count)
        right, y, rframe, ends = extract(image, md, b, size, count)
        require(len(x) == n and starts == ends and lframe == rframe, 'shape and unwind')
        require(len(refs[a]) == len(refs[b]) == incoming, 'incoming sites')
        for start in (a, b):
            for caller, offset, kind in refs[start]:
                limit = image.frame(caller)['range']
                require(0 <= offset <= limit - 5, 'incoming range')
                edge = image.body(caller + offset, 5)
                require(edge[0] == (0xe8 if kind == 'call' else 0xe9), 'direct opcode')
                require(caller + offset + 5 + struct.unpack_from('<i', edge, 1)[0] == start,
                        'direct destination')
        compare(left, right, x, y)
        cases = []
        bindings = []
        for (off, kind, p), (_, _, q) in zip(x, y, strict=True):
            if kind == 'table':
                require((p,q) == (0x60344c, 0x60349c), 'tables')
                cases = targets(image, a, p, starts)
                require(cases == targets(image, b, q, ends), 'dispatch')
            if kind == 'slot' and p != q:
                require((slots[p], slots[q]) == (0x5a8c9f0, 0x5a8ec60), 'distinct last releases')
            bindings.append([off, kind, p, q])
        if count == 263:
            require(cases == [0x29, 0xd0, 0xd0, 0xd6, 0xaa, 0x149, 0x111, 0xc2], 'state order')
            require([off for off, k, p, q in bindings if k == 'slot' and p != q] ==
                    [0x3f, 0x1f6, 0x3f7], 'release fields')
        masked = {k for off, _, _ in x for k in range(off, off+4)}
        rejected = 0
        for i in range(size):
            if i in masked:
                continue
            bad = bytearray(right)
            bad[i] ^= 1
            try:
                compare(left, bad, x, y)
            except ValueError as e:
                require(str(e) == 'fixed bytes', 'unexpected failure')
                rejected += 1
        require(rejected == size - n*4, 'controls')
        identical = sum(p == q for p,q in zip(left, right, strict=True))
        different = sum(p != q for _, _, p, q in bindings)
        require(different == (4 if count == 263 else 26), 'destination count')
        pairs.append(dict(starts=[a,b], size=size, instructions=count, raw_equal=identical,
                          fixed_equal=rejected, sha256=[digest(left), digest(right)], unwind=lframe,
                          callers=[refs[a],refs[b]], fields=bindings, cases=cases))
        print(hex(a), hex(b), 'raw', identical, '/', size, 'fixed', rejected,
              'fields', n, 'distinct destinations', different, 'mutations rejected', rejected)
        print('case offsets', [hex(x) for x in cases], 'direct incoming sites per copy', incoming)
    return dict(target_sha256=unwind.SHA256, pairs=pairs)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    result = json.dumps(replay(), indent=1) + '\n'
    path = HERE / 'pairs.json'
    if args.write:
        path.write_text(result)
    require(result == path.read_text(), 'committed comparison')
