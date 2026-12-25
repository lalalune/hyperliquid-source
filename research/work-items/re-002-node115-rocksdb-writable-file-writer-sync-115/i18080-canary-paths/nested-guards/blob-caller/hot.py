"""RE-001 #18080. Static caller-side visibility of Sync status."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from guards import check, outer, show, plt, reachable, md

start = 0x5e26110
site = 0x5e261ac
guard = 0x5e261fd
code = check(0x13e2b74, start, 436, 0x68, guard)
for i in code.values():
    show(i)


def transfer(c):
    assert c[start+5].op_str == 'rbp, rsi'
    assert c[start+9].op_str == 'rbx, rdi'
    pc = 0x5e2619a
    for op in [
        'movzx edx, byte ptr [rbp + 0x28]', 'mov rsi, qword ptr [rbp]',
        'lea rdi, [rsp + 0x10]', 'mov qword ptr [rsp + 0x58], rax',
        'call 0x6052800', 'mov eax, dword ptr [rsp + 0x10]',
        'mov dword ptr [rbx], eax', 'movzx eax, word ptr [rsp + 0x14]',
        'mov word ptr [rbx + 4], ax', 'mov rax, qword ptr [rsp + 0x18]',
        'mov rdi, qword ptr [rbp + 0x10]', 'mov qword ptr [rbx + 8], rax'
    ]:
        i = c[pc]
        assert i.mnemonic+' '+i.op_str == op
        pc += i.size
    assert pc == 0x5e261cd


transfer(code)
# Shift just the state source by one byte in a private instruction copy.
pc = 0x5e261c0
wrong, = md.disasm(bytes(code[pc].bytes[:-1])+b'\x19', pc)
try:
    transfer({**code, pc: wrong})
except AssertionError:
    print('wrong state source rejected')
else:
    raise RuntimeError('accepted shifted state')

assert reachable(outer, 0x60529d1, None) == {0x60529d1}
stores = (0x5e261b5, 0x5e261bc, 0x5e261c9)
ends = {}
todo = [(start, ())]
while todo:
    pc, path = todo.pop()
    assert pc not in path
    path += (pc,)
    i = code[pc]
    if pc == site:
        assert all(x in path for x in (start+5, start+9, 0x5e2619a, 0x5e2619e, 0x5e261a2))
        assert not set(stores).intersection(path)
        ends['Sync mismatch'] = ends.get('Sync mismatch', 0)+1
        # Only a matching Sync guard can reach the continuation below.
    if i.mnemonic == 'ret' or (i.mnemonic == 'call' and i.op_str == hex(plt)):
        events = tuple(x for x in path if x in (site, *stores, guard))
        assert events == (site, *stores, guard)
        key = 'caller mismatch' if i.mnemonic == 'call' else 'return'
        ends[key] = ends.get(key, 0)+1
        continue
    if i.mnemonic.startswith('j'):
        todo.append((i.operands[0].imm, path))
        if i.mnemonic == 'jmp':
            continue
    todo.append((pc+i.size, path))
print('structural paths', ends)
assert ends == {'Sync mismatch': 8, 'caller mismatch': 16, 'return': 16}
