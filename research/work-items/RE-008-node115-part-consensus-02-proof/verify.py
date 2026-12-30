"""Static #115 tree arm replay. Run from the repository root with Python 3.11+."""
import collections
import hashlib
import mmap
import struct
import sys
from pathlib import Path

import capstone as cs

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-014-tree-next-115"))
import native as tree
from native import cpu

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
MAX = (1 << 64) - 1
if not __debug__:
    raise RuntimeError("assertions required")


def inspect(view):
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    code = {}
    pred = collections.defaultdict(set)
    for start, end in [(0x422e280, 0x422e403), (0x37c4430, 0x37c4644),
                       (0x1680c10, 0x1680c29)]:
        assert view.fde(start) == (start, end)
        raw = view.read(start, end - start)
        ins = {i.address: i for i in md.disasm(raw, start)}
        assert sum(i.size for i in ins.values()) == len(raw)
        print(f"FDE {start:#x}..{end:#x} insns={len(ins)} sha256={hashlib.sha256(raw).hexdigest()}")
        for pc, i in ins.items():
            if i.group(cs.CS_GRP_JUMP):
                assert i.operands[0].type == cs.CS_OP_IMM
                dest = i.operands[0].imm
                assert dest in ins
                pred[dest].add(pc)
            if i.mnemonic not in ("jmp", "ret", "ud2") and pc+i.size < end:
                pred[pc+i.size].add(pc)
        code.update(ins)
    for pc in sorted(code):
        if (0x37c4483 <= pc <= 0x37c448f or pc >= 0x37c4614 and pc < 0x37c4644
                or 0x422e295 <= pc <= 0x422e2cf or pc < 0x1680c29
                or pc in (0x422e290, 0x422e2d3, 0x422e2d7,
                0x422e363, 0x422e3b1, 0x422e3b4, 0x422e3cd, 0x422e3ee)):
            i = code[pc]
            print(f"{pc:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())
    assert code[0x422e363].operands[0].imm == tree.START
    assert code[0x422e290].operands[0].imm == 0x43516d0
    # Sole local entry chain to the apparently uncovered fallthrough.
    chain = [0x37c4483, 0x37c4486, 0x37c4488, 0x37c448b, 0x37c448f,
             0x37c4614, 0x37c4617, 0x37c461b, 0x37c4621]
    for a, b in zip(chain, chain[1:]):
        assert pred[b] == {a}
    assert [code[a].mnemonic for a in chain] == [
        'test', 'je', 'mov', 'and', 'je', 'mov', 'cmp', 'jae', 'jmp']
    assert [code[a].op_str for a in chain[:-1]] == [
        'rdx, rdx', '0x37c44fe', 'rsi, rdx', 'rsi, 7', '0x37c4614',
        'rsi, rdx', 'rdx, 8', '0x37c44c0']
    # Unsigned h<8 reduces the entire possible fallthrough domain to range(8).
    assert not any(h != 0 and h & 7 == 0 for h in range(8))
    print("4621 predecessor chain: no nonzero multiple of eight below eight")

    def rip(pc):
        i = code[pc]
        assert i.operands[-1].mem.base == cs.x86.X86_REG_RIP
        return pc + i.size + i.disp

    slots = {rip(pc) for pc in (0x37c4626, 0x37c4635, 0x37c462d, 0x37c463c)}
    va, _, size = view.sections['.rela.dyn']
    rel = {a: b for a, kind, b in struct.iter_unpack('<QQq', view.read(va, size))
           if kind == 8 and a in slots}
    for pc, line, col in [(0x37c4626, 534, 47), (0x37c4635, 161, 36)]:
        loc = rip(pc)
        length, row, column = struct.unpack('<QII', view.read(loc+8, 16))
        path = view.read(rel[loc], length).decode()
        assert path.endswith('/alloc/src/collections/btree/navigate.rs')
        assert (row, column) == (line, col)
        assert rel[rip(pc+7)] == 0x1680c10
        print(f"{loc:#x} {path}:{row}:{column} -> {rel[rip(pc+7)]:#x}")
    msg = view.read(rip(0x1680c17), code[0x1680c1e].operands[1].imm)
    assert msg == b'called `Option::unwrap()` on a `None` value'
    print(msg.decode())


def evaluate(image, args):
    tag, remaining, ok, selected, root, left, right = args
    m, _ = tree.fixture(image, height=1, fan=2, leaf=1, tag=tag, remaining=remaining)
    for index, weight in enumerate((root, left, right)):
        tree.put(m, tree.addr(index)+8, 8, weight)
    # Start with the stack copy already present. R14:RBX models the prior call.
    for reg, value in [(cpu.RSP, tree.STATE), (cpu.R14, ok), (cpu.RBX, selected)]:
        m.set_reg(reg, value)
    m.pc = 0x422e2cf
    calls = 0
    for _ in range(200):
        if m.pc == 0x422e2d9:
            return "DEQUE", calls
        if m.pc == 0x422e3f5:
            bit = m.get(cpu.RAX, 8)
            assert bit in (0, 1)
            return ("true" if bit else "false"), calls
        if m.pc == 0x422e363:
            assert m.get(cpu.RDI, 64) == tree.STATE
            calls += 1
            kind, _ = tree.step(m)
            if kind in ('PARENT', 'TAG'):
                return kind, calls
            m.set_reg(cpu.RSP, tree.STATE)
            m.pc = 0x422e368
        else:
            assert 0x422e2cf <= m.pc < 0x422e3f5
            m.step()
    raise ValueError("caller step bound")


def cases():
    for weights in [(1, 1, 1), (2, 0, 1), (0, 0, 0), (MAX-2, 1, 1),
                    (MAX, 1, 0), (0, MAX, 1), (1 << 63, 0, 0)]:
        total = sum(weights)
        pivot = 2 * total // 3
        for selected in sorted({0, pivot, pivot+1, MAX}):
            yield (1, 3, 1, selected, *weights)
    for tag in (0, 2, 1, (1 << 32)+1, (1 << 32)+2):
        for remaining in (0, 1, 2, 3, 4):
            yield (tag, remaining, 0, MAX, 2, 3, 4)
    yield (1, 4, 1, MAX, MAX, 1, 0)
    yield (1, 4, 1, MAX, 0, MAX, 1)
    yield (1, 4, 1, MAX, 0, MAX, 0)
    yield (1, 1, 1, 2, MAX, 2, MAX)
    yield (1, 2, 1, 2, 1, 2, MAX)


def main():
    im = tree.Image()
    try:
        assert hashlib.sha256(im.data).hexdigest() == SHA
        print(SHA, "capstone", cs.__version__, "python", sys.version.split()[0])
        inspect(im.view)
        results = {args: evaluate(im, args) for args in cases()}
        rows = ''.join('\t'.join(map(str, (*args, result)))+'\n'
                       for args, (result, _) in results.items())
        path = HERE / 'cases.tsv'
        if sys.argv[1:] == ['--record']:
            path.write_text(rows, encoding="utf-8")
        assert path.read_text(encoding="utf-8") == rows
        print(len(results), "rows", collections.Counter(x[0] for x in results.values()))
        for args, result in results.items():
            if args[1] == 4:
                print(args, result)
        # Corrupt a private mapping after authentication. Re-decode on each run.
        im.data = mmap.mmap(im.view.file.fileno(), 0, access=mmap.ACCESS_COPY)
        for va, before, after in [(0x422e3ef, 0x92, 0x93), (0x422e3b4, 0x72, 0x73),
                                  (0x37c4445, 0x85, 0x84)]:
            offset = im.view.offset(va)
            assert im.data[offset] == before
            im.data[offset] = after
            im.cache.clear()
            changed = sum(evaluate(im, args)[0] != r[0] for args, r in results.items())
            assert changed > 0
            print(f"rejected {va:#x} {before:02x}->{after:02x}: {changed} different outcomes")
            im.data[offset] = before
    finally:
        im.close()


if __name__ == '__main__':
    main()
