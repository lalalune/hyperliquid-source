from pathlib import Path
import sys
import subprocess
import hashlib

here = Path(__file__).resolve().parent
sys.path.insert(0, str(here.parent / "RE-004-i3913-register-referrer-emulation"))
import verify as v

x = v.x
image = x.load_image(x.BINARY, v.SHA)
v.static_facts(image)
entry, search = v.REF_ENTRY, 0x4556550
for start, end in [(entry, 0x3ccbba4), (search, 0x4556717)]:
    assert image.exact_fde(start) == (start, end)
    print(hex(start), hex(end), hashlib.sha256(v.raw(image, start, end-start)).hexdigest())
calls = [row.va for row in x.decode_range(image, v.START, v.END) if row.target == entry]
assert calls == [0x3c1941c, 0x3c19665]
print("parent calls", *map(hex, calls))


class Conversion(Exception):
    pass


def stop(name):
    def hook(m):
        raise Conversion(name)
    return hook


def key(i):
    return b'\x91' * 19 + bytes([i])


def fixture(kind, n, q, patches=None, mode=0):
    refs = [(key(2*i+1), f'R{i:02}', i+1, 9, 11) for i in range(n)]
    c = v.case('lookup', mode, key(q), 'NEW', refs=refs,
               ref_repr='tree' if kind == 'tree' else 'deque')
    r = v.Run(image, c, patches)
    r.m.real |= {entry, search}
    del r.m.calls[entry]
    r.m.calls.update({0x387feb0: stop('promote'), 0x3dacee0: stop('compact')})
    if kind == 'ring':
        cap, buf, head, length = r.words(v.REF_AT, 4)
        slots = ['-'] * cap
        for i in range(length):
            j = (head+i) % cap
            slots[j] = r.mem.bytes_at(buf+j*104, 20).hex()
        return r, f'{head} ' + ' '.join(slots), []
    # Three separators and four balanced leaves, with values before keys.
    keys = [a for a, *_ in refs]
    parts = [[]]
    for i in range(4):
        size = (n-3+i)//4
        parts.append(keys[:size])
        keys = keys[size:]
        if i != 3:
            parts[0].append(keys.pop(0))
    assert not keys
    nodes = [r.alloc(0x500) for _ in parts]
    for i, (node, users) in enumerate(zip(nodes, parts)):
        r.mem.write(node+0x456, 2, len(users))
        if i:
            r.mem.write(node+0x370, 8, nodes[0])
            r.mem.write(node+0x454, 2, i-1)
            r.mem.write(nodes[0]+0x458+8*(i-1), 8, node)
        for j, u in enumerate(users):
            at = node + j*80
            r.mem.put_bytes(at, r.mem.bytes_at(r.ref_at[u], 80))
            r.ref_at[u] = at
            r.mem.put_bytes(node+0x378+20*j, u)
    for i, word in enumerate([v.MIN, nodes[0], 1, n]):
        r.mem.write(v.REF_AT+8*i, 8, word)
    return r, ' '.join(','.join(u.hex() for u in p) for p in parts), nodes


def observe(kind, n, q, patches=None):
    r, layout, nodes = fixture(kind, n, q, patches)
    line = f'{key(q).hex()} {kind} {layout}'
    try:
        r.m.run(entry, {x.RDI:v.OUT, x.RSI:v.REF_AT, x.RDX:v.USER_AT})
    except Conversion as branch:
        return line, str(branch)
    tag, a, b, i, extra = r.words(v.OUT, 5)
    label = ['vacant', 'occupied'][tag]
    if kind == 'ring':
        assert a == 0 and b == v.REF_AT
        if not tag:
            assert r.mem.bytes_at(v.OUT+32, 20) == key(q)
        return line, f'{label} ring {i}'
    if tag:
        idx = nodes.index(a)
        assert b == int(idx == 0) and extra == v.REF_AT+8
    else:
        assert a == v.REF_AT+8 and i == 0
        assert r.mem.bytes_at(v.OUT+40, 20) == key(q)
        idx, i = nodes.index(b), extra
    return line, f'{label} tree {idx} {i}'


cases = [(kind, n, q) for kind, sizes in [('ring',[0,1,7,31,32,63,64]), ('tree',[31,32,33,47])]
         for n in sizes for q in range(2*n+1)]
rows = [observe(*c) for c in cases]
result = subprocess.run(['work/i3913-entry'], input=''.join(line+'\n' for line,_ in rows),
                        text=True, capture_output=True, check=True)
for case, (_, target), rust in zip(cases, rows, result.stdout.splitlines(), strict=True):
    assert target == rust, (case, target, rust)
    if case[2] in (0, 1, 15, case[1]*2):
        print(*case, target, '=', rust)
print('matched', len(rows), hashlib.sha256(result.stdout.encode()).hexdigest())

for addr, old, new, case in [
    (0x3ccb7a0, 32, 33, ('tree', 32, 1)),
    (0x3ccb8da, 63, 62, ('ring', 63, 0)),
    (0x3ccba71, 20, 19, ('tree', 32, 0)),
]:
    assert v.raw(image, addr, 1) == bytes([old])
    expected = observe(*case)[1]
    changed = observe(*case, patches={addr:new})[1]
    assert expected != changed
    print('mutant', hex(addr), old, new, case, expected, '->', changed)

for kind, n in [('tree', 32), ('ring', 63)]:
    for q in (1, 15, 17, 2*n-1, 0):
        for mode in (0, 1):
            r, _, nodes = fixture(kind, n, q, mode=mode)
            if kind == 'ring':
                r.ref_vacant = (0, None)
            elif not q:
                def insert(m):
                    ptr = r.r(x.RSI)
                    assert r.words(ptr, 4) == (v.REF_AT+8, nodes[1], 0, 0)
                    assert r.mem.bytes_at(ptr+32, 20) == key(0)
                    r.ref_vacant = (0, r.mem.bytes_at(ptr, 56))
                    r.on_ref_tree_insert(m)
                r.m.calls[v.REF_TREE_INSERT] = insert
            actual = r.run()
            assert entry in r.m.seen and calls[1-mode] in r.m.seen
            baseline = v.Run(image, r.c).run()
            for field in ('status', 'refs', 'codes', 'code_repr'):
                assert actual[field] == baseline[field], (field, kind, n, q, mode)
            record = next((row[1] for row in actual['refs'] if row[0] == key(q)), None)
            print('parent', kind, n, q, mode, hex(actual['status']), record)
