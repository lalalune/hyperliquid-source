"""RE-001 #3906. Compare the graph of two independently compiled vote collectors to node #115."""
import struct
import sys
from hashlib import sha256
from pathlib import Path

import capstone as cs

sys.path.insert(0, 'tools')
sys.path.insert(0, 'research/work-items/RE-001-node115-foundation-json-time')
from replay import census, eh_frame_records, rebuild

A = 0x3cc0bb0
TABLES = [(0x7b87b4, 113), (0x7b8978, 18), (0x7b89c0, 6)]
MD = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
MD.detail = True


def disassemble(code):
    ins = {i.address: i for i in MD.disasm(code, 0)}
    if not (sum(i.size for i in ins.values()) == len(code)):
        raise AssertionError()
    return ins


def sites(table):
    # No LPStart, indirect pcrel type table, ULEB128 call-site entries.
    if not (table[:5] == bytes.fromhex('ff9b41013a')):
        raise AssertionError()
    data = iter(table[5:63])

    def integer(x):
        n = shift = 0
        while x >= 128:
            n |= (x & 127) << shift
            shift += 7
            x = next(data)
        return n | (x << shift)

    return [(integer(k), integer(next(data)), integer(next(data)), integer(next(data))) for k in data]


def landing(sites, addr):
    hits = [(p, action) for begin, size, p, action in sites if begin <= addr < begin + size]
    if not (len(hits) <= 1):
        raise AssertionError()
    return hits[0] if hits else None


def graph(src, dst, fields, seeds):
    # Follow the two observed forwarding edges. Check their actual instructions first.
    if not ((src[0x1256].mnemonic, src[0x1256].op_str) == ('jmp', '0x3ac')):
        raise AssertionError()
    if not ((dst[0xaee].mnemonic, dst[0xaee].op_str) == ('jmp', '0x1251')):
        raise AssertionError()
    queue = seeds.copy()
    seen, back = {}, {}
    reversals = []
    while queue:
        x, y = queue.pop()
        if x == 0x1256:
            x = 0x3ac
        if y == 0xaee:
            y = 0x1251
        if x in seen or y in back:
            if not (seen.get(x) == y and back.get(y) == x):
                raise AssertionError()
            continue
        i, j = src[x], dst[y]
        seen[x], back[y] = y, x
        n, m = x + i.size, y + j.size
        if i.mnemonic.startswith('j') and i.op_str.startswith('0x'):
            if not (j.mnemonic.startswith('j') and j.op_str.startswith('0x')):
                raise AssertionError()
            u, v = i.operands[0].imm, j.operands[0].imm
            if i.mnemonic == j.mnemonic:
                queue.append((u, v))
                if i.mnemonic != 'jmp':
                    queue.append((n, m))
            else:
                if not ((i.mnemonic, j.mnemonic) == ('jne', 'je')):
                    raise AssertionError()
                reversals.append((x, y))
                queue.extend([(u, m), (n, v)])
        else:
            if not (i.size == j.size):
                raise AssertionError()
            if n - 4 in fields and i.size >= 5:
                if not (i.bytes[:-4] == j.bytes[:-4] and i.bytes[-4:] == bytes(4)):
                    raise AssertionError()
            else:
                if not (i.bytes == j.bytes):
                    raise AssertionError()
            if i.mnemonic not in ('ud2', 'jmp', 'ret') and n < 9343:
                queue.append((n, m))
    if not (reversals == [(0x1250, 0x124b)]):
        raise AssertionError()
    if not (set(src) - seen.keys() == {0x1256} and set(dst) - back.keys() == {0xaee}):
        raise AssertionError()
    return seen


def compare(t, imports, frame, directory):
    candidates = []
    for path in (directory / 'x86_64-unknown-linux-gnu/release/deps').glob('vote_maps_probe-*.vote_maps-*.rcgu.o'):
        obj = census.Obj(path)
        for fn in obj.funcs:
            if 'from_unique_rows' in fn[0] and 'VoteGlobalAction' in fn[0]:
                candidates.append((obj, fn))
    (obj, fn), = candidates
    symbol, body, rel, sec, offset = fn
    code = t.read(A, frame['end'] - A)
    if not ((offset, len(body), len(code)) == (0, 9343, 9346)):
        raise AssertionError()
    src, dst = map(disassemble, [body, code])
    if not (len(src) == len(dst) == 1862):
        raise AssertionError()
    print(census.demangle([symbol])[0])
    for blob in [body, code]:
        print(len(blob), sha256(blob).hexdigest())
    print('raw aligned equal', sum(x == y for x, y in zip(body, code)), 'trailing', len(code)-len(body))
    raw, = [obj.bytes(i) for i, h in enumerate(obj.sections) if h.name == '.gcc_except_table.' + symbol]
    linked = t.read(frame['lsda'], len(raw))
    if not (raw[63:] == linked[63:]):
        raise AssertionError()
    left, right = sites(raw), sites(linked)
    print('LSDA', raw.hex(), linked.hex())
    seeds = [(0, 0)]
    for u, v in zip(left, right, strict=True):
        if not (u[1] == v[1] and u[3] == v[3] and bool(u[2]) == bool(v[2])):
            raise AssertionError()
        if u[2]:
            seeds.append((u[2], v[2]))
    leal = [i for i in src.values() if i.mnemonic == 'lea' and 'rip' in i.op_str]
    lear = [i for i in dst.values() if i.mnemonic == 'lea' and 'rip' in i.op_str]
    roots = [(d, sym, add+4) for d, kind, sym, add in rel if kind == 2]
    pairs = []
    for (base, count), (d, sym, start), i, j in zip(TABLES, roots, leal, lear, strict=True):
        if not (d == i.address + i.disp_offset):
            raise AssertionError()
        if not (base == A + j.address + j.size + j.disp):
            raise AssertionError()
        table = obj.relocs[sym['st_shndx']]
        block = []
        for pos in range(0, 4*count, 4):
            kind, target, delta = table[start + pos]
            if not (kind == 2 and target['st_shndx'] == sec):
                raise AssertionError()
            x = delta - pos
            y = base + struct.unpack('<i', t.read(base+pos, 4))[0] - A
            if not (x in src and y in dst):
                raise AssertionError()
            block.append((x, y))
        print(hex(base), count, ' '.join(f'{x:x}/{y:x}' for x, y in block))
        pairs.extend(block)
    fields = {d for d, *_ in rel}
    if not (len(fields) == 71):
        raise AssertionError()
    seen = graph(src, dst, fields, seeds + pairs)
    for i, j in zip(leal, lear):
        if not (seen[i.address] == j.address and seen[i.address+14] == j.address+14):
            raise AssertionError()
        if not (src[i.address+14].mnemonic == 'jmp' and src[i.address+14].op_str == 'rax'):
            raise AssertionError()
    print('paired', len(seen), 'plus forwarding jumps +1256 / +aee, jne +1250 versus je +124b')
    names = census.demangle([sym.name or obj.sections[sym['st_shndx']].name.removeprefix('.text.')
                             for d, kind, sym, add in rel])
    calls = {}
    for (pos, kind, sym, add), name in zip(rel, names, strict=True):
        x, = [x for x, i in src.items() if x <= pos and x+i.size == pos+4]
        y = seen[x]
        if not (src[x].size >= 5):
            raise AssertionError()
        end = y + dst[y].size
        dest = A + end + struct.unpack_from('<i', code, end-4)[0]
        if kind == 2:
            if not (dest in dict(TABLES)):
                raise AssertionError()
            continue
        if not (add == -4 and src[x].mnemonic == 'call'):
            raise AssertionError()
        a, b = landing(left, x), landing(right, y)
        if not (b == ((seen[a[0]], a[1]) if a else None)):
            raise AssertionError()
        if kind == 9:
            if dest in imports.imports:
                if not (imports.imports[dest] == name == 'bcmp'):
                    raise AssertionError()
            else:
                if not (t.rel[dest] in t.fde):
                    raise AssertionError()
        else:
            if not (kind == 4 and (dest in t.fde or imports.plt_import(dest) == name == '_Unwind_Resume')):
                raise AssertionError()
        if not (calls.setdefault(name, dest) == dest):
            raise AssertionError()
        print(f'call {x:x}/{y:x} {kind} {dest:x} {t.rel.get(dest, dest):x}', name)
    print('callee names and destinations', len(calls), len(set(calls.values())))
    if not (len(set(calls.values())) == 30):
        raise AssertionError()
    bad = pairs.copy()
    if not (bad[0][1] != bad[1][1]):
        raise AssertionError()
    bad[0] = (bad[0][0], bad[1][1])
    broken = bytearray(code)
    broken[0] ^= 1
    direction = bytearray(code)
    if not (direction[0x124b:0x124d] == b'\x0f\x84'):
        raise AssertionError()
    direction[0x124c] ^= 1
    for altered, edges in [(dst, bad), (disassemble(bytes(broken)), pairs),
                           (disassemble(bytes(direction)), pairs)]:
        try:
            graph(src, altered, fields, seeds + edges)
        except AssertionError:
            continue
        raise AssertionError('accepted damaged code or jump table')
    print('rejected changed first instruction, branch condition and first table slot')
    return body, seen, calls, pairs, raw


if __name__ == '__main__':
    t = census.Target()
    imports = rebuild.Target()
    frame, = [r for r in eh_frame_records(t.raw)[1] if r['start'] == A]
    print(census.SHA, frame)
    for caller, site in [(0x3739a70, 0x3739c7e), (0x3744b40, 0x3744de8)]:
        op = disassemble(t.read(caller, t.fde[caller]-caller))[site-caller]
        if not (op.mnemonic == 'call' and caller + op.operands[0].imm == A):
            raise AssertionError()
        print(hex(caller), hex(t.fde[caller]), hex(site))
    one, two = map(Path, sys.argv[1:])
    if not (one.resolve() != two.resolve()):
        raise AssertionError()
    first = compare(t, imports, frame, one)
    second = compare(t, imports, frame, two)
    if not (first == second):
        raise AssertionError()
