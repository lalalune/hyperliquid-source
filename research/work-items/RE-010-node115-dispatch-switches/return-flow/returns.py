"""Check every normal arm exit and the complete common return path."""
import json
import struct
from pathlib import Path
import sys
import capstone

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'result-flow'))
from check import ARMS, v, require


def reach(code, pc, join, expected, seen=()):
    if pc == join:
        return [len(seen)]
    require(pc not in seen and len(seen) < 100, 'loop')
    ins = code[pc]
    if ins.mnemonic == 'call':
        require(pc == expected, 'unexpected call')
        expected = None
    require(ins.mnemonic not in ('ret', 'ud2'), 'early exit')
    edges = [] if ins.mnemonic == 'jmp' else [pc + ins.size]
    if ins.mnemonic.startswith('j'):
        edges.append(int(ins.op_str, 0))
    return [n for edge in edges for n in reach(code, edge, join, expected, seen + (pc,))]


def audit(body, base, rows, refs):
    code = v.decode(body, base)
    seq = list(code.values())
    [join] = [i.address for i in seq if i.mnemonic == 'cmp' and i.op_str == 'ebp, 0x3b9aca00']
    counts = []
    for i, row in enumerate(rows):
        entry = int(row[3 if base else 4], 0)
        call, bypass, args, _ = v.walk(code, entry)
        if i and i not in (*ARMS, 63, 64):
            writes = [x for x in args if x.op_str.startswith('rdi,')]
            require(writes[-1].mnemonic == 'lea' and
                    writes[-1].op_str == 'rdi, [rsp + 0x70]', 'reply slot')
        paths = reach(code, entry, join, call.address if call else None)
        require(len(paths) == 1 + int(i in ARMS) + int(bypass and i != 0), 'edge count')
        counts.append(len(paths))
    tail = iter(i for i in seq if i.address >= join)
    def take(op, args=None):
        ins = next(tail)
        require(ins.mnemonic == op and (args is None or ins.op_str == args),
                f'{ins.address:#x} expected {op} {args}, got {ins.mnemonic} {ins.op_str}')
        return ins

    def helper(name, va):
        ins = take('call')
        if base:
            require(v.dest(ins) == va, 'helper')
        else:
            [ref] = [r for r in refs if r['offset'] == ins.address + 1]
            require(ref['method'] == name and ref['kind'] == 4 and
                    int(ref['target_va'], 0) == va, 'helper relocation')
        return hex(ins.address)

    take('cmp')
    skip = int(take('je').op_str, 0)
    take('mov', 'edi, 1')
    clock = helper('clock', 0x5c842e0)
    end, start, frame = (0x108, 0xf0, 0x118) if base else (0xf0, 0x100, 0x128)
    for offset, seconds, nanos in [(end, 'rax', 'edx'), (start, 'r14', 'ebp')]:
        take('mov', f'qword ptr [rsp + {offset:#x}], {seconds}')
        take('mov', f'dword ptr [rsp + {offset+8:#x}], {nanos}')
    take('mov', 'rdi, rsp')
    take('lea', f'rsi, [rsp + {end:#x}]')
    take('lea', f'rdx, [rsp + {start:#x}]')
    elapsed = helper('elapsed', 0x5c84210)
    require(any(i.mnemonic == 'sub' and i.op_str == f'rsp, {frame:#x}' for i in seq[:10]),
            'frame')
    saved = [i for i in seq if i.address < join and
             any(i.reg_name(r) in ('rbx', 'ebx', 'bx', 'bl', 'bh') for r in i.regs_access()[1])]
    require([(i.mnemonic, i.op_str) for i in saved] == [('mov', 'rbx, rdi')], 'return pointer')
    lanes, output = {}, {}
    for j in range(16):
        ins = take('movaps')
        require(j or ins.address == skip, 'clock bypass')
        dst, src = ins.operands
        if src.type == capstone.CS_OP_MEM:
            mem = src.mem
            require(ins.reg_name(mem.base) == 'rsp' and not mem.index, 'load')
            lanes[dst.reg] = mem.disp
        else:
            mem = dst.mem
            require(ins.reg_name(mem.base) == 'rbx' and not mem.index, 'store')
            output[mem.disp] = lanes[src.reg]
    require(output == {j: j + 112 for j in range(0, 128, 16)}, 'lane permutation')
    take('mov', 'rax, rbx')
    take('add', f'rsp, {frame:#x}')
    for reg in ['rbx', 'r12', 'r13', 'r14', 'r15', 'rbp']:
        take('pop', reg)
    stop = take('ret').address + 1
    return dict(arms=len(counts), paths=sum(counts), join=hex(join), clock=clock,
                elapsed=elapsed, copy=hex(skip), stop=hex(stop), frame=frame,
                lanes=output, sha256=v.digest(body), raw=body[join-base:stop-base].hex())


def main():
    node = v.read_target(v.NODE.read_bytes())
    obj, repeat = [v.Object(v.compile_roots()) for _ in range(2)]
    v.DECODER.detail = True
    report = dict(target=v.SHA, capstone=capstone.__version__, flags=v.FLAGS)
    for name in ('direct', 'timed'):
        rec, body, rows = v.switch(node, obj, name, 0)
        require(obj.function(name) == repeat.function(name), 'build drift')
        base, _, size = v.SWITCHES[name]
        off = node.offset(base)
        raw = node.blob[off:off+size]
        target = audit(raw, base, rows, [])
        source = audit(body, 0, rows, rec['relocations'])
        a, b = [bytes.fromhex(r['raw']) for r in (target, source)]
        require(len(a) == len(b), 'return extent')
        diffs = [i for i, (x, y) in enumerate(zip(a, b)) if x != y]
        # Place the common exit at the target join, applying only the two
        # PLT32 relocations validated above. Retain every stack displacement.
        placed = bytearray(b)
        for method, va in [('clock', 0x5c842e0), ('elapsed', 0x5c84210)]:
            node.exact_fde(va)
            offset = int(source[method], 0) + 1
            [ref] = [r for r in rec['relocations'] if r['offset'] == offset]
            field = offset - int(source['join'], 0)
            struct.pack_into('<i', placed, field,
                             va + ref['addend'] - (int(target['join'], 0) + field))
            require(placed[field-1:field+4] == a[field-1:field+4], 'call displacement')
        remaining = [i for i, (x, y) in enumerate(zip(a, placed)) if x != y]
        print(name, 'placed differences', remaining)
        for pos, reason in [(14, 'helper'), (7, 'clock bypass'),
                            (int(target['copy'], 0)-int(target['join'], 0)+11, 'lane permutation')]:
            damaged = bytearray(raw)
            damaged[int(target['join'], 0)-base+pos] ^= 16
            try:
                audit(bytes(damaged), base, rows, [])
            except ValueError as e:
                require(str(e) == reason, str(e))
            else:
                raise ValueError('accepted corruption')
        report[name] = dict(target=target, source=source, different_offsets=diffs,
                            placed=placed.hex(), placed_differences=remaining)
        print(name, target['arms'], target['paths'], 'raw equal', len(a)-len(diffs),
              '/', len(a), 'three controls rejected')
    (HERE / 'returns.json').write_text(json.dumps(report, indent=2) + '\n')


if __name__ == '__main__':
    main()
