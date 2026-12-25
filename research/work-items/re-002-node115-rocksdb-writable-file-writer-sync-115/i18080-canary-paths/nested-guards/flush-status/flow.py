"""RE-001 #18080. Track Flush status and writer effects to Sync's guard."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from guards import body, outer, cs, show, plt

code = body(0x14006a8, 0x6051a20, 2908)
loads = {0x6051cda: 0xa0, 0x6051d6d: 0x50, 0x605212f: 0xa0}
stores = {0x6051d14, 0x60521c6, 0x60524f9}
tests = {0x6051d0b, 0x6051f12, 0x6052196, 0x60521bd}
for pc in sorted(set(loads) | stores | tests | {
        0x6051a2c, 0x6051a4b, 0x6051a52, 0x6051a54, 0x6051a5f,
        0x6051f5b, 0x6051f69, 0x6052425}):
    show(code[pc])
    if pc in tests:
        show(code[pc + code[pc].size])
for pc in (0x605281f, 0x6052826, 0x6052828, 0x605289b, 0x60528a3,
           0x60528a6, 0x60528ab, 0x60528af, 0x60529a0, 0x60529cc):
    show(outer[pc])


def ins(i):
    return i.mnemonic + ' ' + i.op_str


assert [ins(outer[a]) for a in (0x605281f, 0x6052826, 0x6052828, 0x605289b,
        0x60528a3, 0x60528a6, 0x60528ab, 0x60528af, 0x60529a0, 0x60529cc)] == [
    'movzx eax, byte ptr [rsi + 0x89]', 'test al, al', 'je 0x6052898',
    'mov rdi, rsp', 'mov rbp, rsi', 'call 0x6051a20', 'cmp byte ptr [rsp], 0',
    'jne 0x60529a0', 'mov byte ptr [rbp + 0x89], 1', 'jmp 0x6052875']
assert [ins(code[a]) for a in (0x6051a2c, 0x6051a4b, 0x6051a52, 0x6051a54,
        0x6051a5f, 0x6051f5b, 0x6051f69)] == [
    'mov r12, rdi', 'movzx eax, byte ptr [rsi + 0x89]', 'test al, al',
    'jne 0x6052000', 'mov rbx, rsi', 'xor r15d, r15d', 'mov byte ptr [r12], r15b']
for pc, off in loads.items():
    assert ins(code[pc]) == f'movzx r15d, byte ptr [rsp + {off:#x}]'
assert all(ins(code[a]) == 'mov byte ptr [rbx + 0x89], 1' for a in stores)


def paths(drop=None, invert=None):
    # (pc, most recent R15 definition, nonzero, writer store, sret byte nonzero)
    todo = [(0x6051a20, 0, None, 0, None)]
    seen, results = set(), set()
    while todo:
        state = todo.pop()
        if state in seen:
            continue
        seen.add(state)
        pc, src, nz, store, out = state
        i = code[pc]
        nxt = pc + i.size
        if i.mnemonic == 'ret':
            assert out is not None
            results.add((src, store, out))
            continue
        if i.mnemonic == 'call' and i.op_str == hex(plt):
            continue
        if pc in tests:
            j = code[nxt]
            assert ins(i) == 'test r15b, r15b' and j.mnemonic in ('je', 'jne')
            assert nz is not None
            take = (nz == (j.mnemonic == 'jne')) ^ (pc == invert)
            nxt = j.operands[0].imm if take else nxt + j.size
        elif pc == 0x6051a54:
            pass  # Same writer, no intervening call since Sync's zero test.
        elif pc in loads:
            todo.extend((nxt, pc, v, store, out) for v in (False, True))
            continue
        elif pc == 0x6051f5b:
            src, nz = pc, False
        elif pc in stores:
            assert not store
            if pc != drop:
                store = pc
        elif pc == 0x6051f69:
            assert out is None and nz is not None
            out = nz
        elif i.group(cs.CS_GRP_JUMP):
            todo.append((i.operands[0].imm, src, nz, store, out))
            if i.mnemonic == 'jmp':
                continue
        elif i.mnemonic != 'pop':
            written = {i.reg_name(r) for r in i.regs_access()[1]}
            assert not written.intersection({'r15', 'r15d', 'r15w', 'r15b', 'rbx', 'r12'}) or pc in (0x6051a2c, 0x6051a5f)
            for op in i.operands:
                if op.type == cs.CS_OP_MEM and op.access & cs.CS_AC_WRITE:
                    base, off = i.reg_name(op.mem.base), op.mem.disp
                    if base == 'rbx':
                        assert off >= 0x8a or off + op.size <= 0x88
                    if base == 'r12':
                        assert off > 0
        todo.append((nxt, src, nz, store, out))
    return results


rows = paths()
assert len(rows) == 5 and {s for _, s, err in rows if err} == stores
assert all(bool(s) == err for _, s, err in rows)
for source, store, err in sorted(rows):
    print('source', hex(source), 'Flush store', hex(store), 'nonzero', err,
          'Sync repeats store' if err else 'continue to receiver')
for a in sorted(stores):
    assert any(err and not s for _, s, err in paths(drop=a))
    print('omission detected', hex(a))
for a in sorted(tests):
    assert any(err != bool(s) for _, s, err in paths(invert=a))
    print('branch inversion detected', hex(a))
