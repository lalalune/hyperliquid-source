"""RE-001 #18080: contrast pre-copy and post-copy unwind paths."""
from pathlib import Path
import sys

parent = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(parent), str(parent.parent/'unwind')]
from hot import start, site, code, stores
from trace import body, table, endpoints, show, results, resume, plt

pads = table(0x13e2b74, start, code)
code.update(body(0x13e2ba4, 0x5e260da, 53))
after = 0x5e261df
guard = 0x5e26100
assert pads[site] == 0x5e262b8 and pads[after] == 0x5e262ac
assert pads[0x5e26171] is None
assert code[0x5e260f2].op_str == 'rax, qword ptr [rsp + 0x68]'
assert code[0x5e260f7].op_str == 'rax, qword ptr fs:[0x28]'
assert code[0x5e260f7].mnemonic == 'sub'
assert code[0x5e260e8].op_str == 'rdi, [rsp + 0x20]'
assert code[0x5e260ed].op_str == code[0x5e261ea].op_str == '0x5d50030'
assert code[0x5e260da].op_str == 'rdi, qword ptr [rbx + 8]'
assert code[0x5e260e3].op_str == '0x63f0dc0'
extra = {0x5e260da, 0x5e260de, 0x5e260e1, 0x5e260e3}


def route(pad, copied):
    pcs, targets = endpoints(code, pad, guard)
    assert pcs.isdisjoint(stores)
    assert pcs & extra == (extra if copied else set())
    assert {0x5e260e8, 0x5e260ed, 0x5e260f2, 0x5e260f7, guard} <= pcs
    return pcs, targets


before, caller = route(pads[site], False)
later, _ = route(pads[after], True)
for pc in sorted(before | later):
    show(code[pc])
try:
    route(pads[after], False)
except AssertionError:
    print('post-copy landing pad rejected for Sync')
else:
    raise RuntimeError('accepted wrong cleanup')
# A terminating mismatch prevents inspection of every later frame.
paths = set()
for bits in range(8):
    path = []
    for j, frame in enumerate((results[0x604c8ab], results[0x60527e9], caller)):
        path.append(frame[bool(bits & (1 << j))])
        if path[-1] == hex(plt):
            break
    print('mismatch mask', bits, path)
    paths.add(tuple(path))
assert len(paths) == 4
