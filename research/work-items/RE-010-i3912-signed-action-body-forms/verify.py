#!/usr/bin/env python3
"""The three forms of a signed action body in node #115, run from the pinned file by instruction emulation.

Each case is given to the selector 0x38d96c0. An accepted case is then given to the Action serializer 0x2bce570 with
named fields and binary data, the form that the signer hashes, and an order that came in the compact form is written
again by 0x37b97a0. `vectors.tsv` keeps the results. No captured program is started.

    verify.py            compare with vectors.tsv and run the controls
    verify.py --write    replace vectors.tsv
"""
import hashlib
import importlib.util
import pathlib
import random
import re
import struct
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
import x86_115 as X  # noqa: E402

TARGET = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
SELECT, ORDER, ROW, MULTI = 0x38D96C0, 0x36AC420, 0x3BE5340, 0x3C262A0
RECORD, NAMED, WRITE = 0x31FE860, 0x2BCE570, 0x37B97A0
SIZES = {SELECT: 1428, ORDER: 1762, ROW: 1004, MULTI: 1331}
SRC = X.HEAP_BASE + 0x100
OUT, SER, RET = X.STACK_TOP - 0x8000, X.STACK_TOP - 0x7000, X.STACK_TOP - 0x6800
VEC = X.HEAP_BASE + 0x20
BCMP, ERR, OK = 0x64DF9F8, 0xE2, 0x1A2


def load(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


BASE = load(HERE.parent / 'RE-010-i3912-validator-l1-vote-rmp-bytes/verify.py', 'rmp_harness')
need = BASE.need
_decode, _step = X.decode, X.Machine.step


def decode(read, va):
    """tools/x86_115.py lacks these two register forms, which 0x3c25eb0's digit reversal uses."""
    raw = bytes(read(va, 6))
    if raw[:3] == b'\xf3\x0f\x70' and raw[3] >= 0xC0:
        return X.Insn(va, 5, 'pshufhw', ('x', raw[3] >> 3 & 7), ('x', raw[3] & 7), 16, target=raw[4])
    if raw[:3] == b'\x66\x0f\x68' and raw[3] >= 0xC0:
        return X.Insn(va, 4, 'punpckhbw', ('x', raw[3] >> 3 & 7), ('x', raw[3] & 7), 16)
    return _decode(read, va)


class Machine(X.Machine):
    __slots__ = ()

    def step(self, row):
        if row.op == 'pshufhw':
            v, high = self.xmm[row.b[1]], 0
            for i in range(4):
                high |= (v >> (64 + 16 * (row.target >> 2 * i & 3)) & 0xFFFF) << 16 * i
            self.xmm[row.a[1]] = v & X.MASK[8] | high << 64
            return row.next
        if row.op == 'punpckhbw':
            a, b = (self.xmm[r[1]].to_bytes(16, 'little') for r in (row.a, row.b))
            self.xmm[row.a[1]] = int.from_bytes(bytes(x for i in range(8, 16) for x in (a[i], b[i])), 'little')
            return row.next
        return _step(self, row)


X.decode, X.Machine = decode, Machine


def bcmp(m):
    n = m.regs[X.RDX]
    m.regs[X.RAX] = int(n and m.memory.bytes_at(m.regs[X.RDI], n) != m.memory.bytes_at(m.regs[X.RSI], n))


def run(img, body, permit, patches=None):
    """(tag, detail, named, rewritten); tag 0x1a2 is success."""
    m, heap = BASE.machine(img, patches)
    m.step_limit = 3_000_000
    m.memory.statics[BCMP] = 0xFEED1000
    m.slots[0xFEED1000] = bcmp
    mem = m.memory
    mem.put_bytes(SRC, body)
    m.run(SELECT, {X.RDI: OUT, X.RSI: SRC, X.RDX: len(body), X.RCX: permit})
    if mem.read(OUT, 8) == ERR:
        tag = mem.read(OUT + 0x10, 2)
        detail = b''
        if tag in (0xB2, 0x88):
            detail = mem.bytes_at(OUT + 0x12, 1)
        return tag, detail, b'', b''
    kind = mem.read(OUT, 8)
    mem.put_bytes(VEC, struct.pack('<3Q', 0, 1, 0))
    mem.put_bytes(SER, struct.pack('<Q4B', VEC, 0, 4, 0, 1))   # depth 1024, binary data, named fields
    m.run(NAMED, {X.RDI: RET, X.RSI: OUT, X.RDX: SER})
    need(mem.read(RET, 8) == BASE.OK, 'serializer result')
    _, p, n = struct.unpack('<3Q', mem.bytes_at(VEC, 24))
    named = mem.bytes_at(p, n)
    again = b''
    if kind == 0x94 and body[0] == 1:
        m.run(WRITE, {X.RDI: RET, X.RSI: OUT + 8})
        words = struct.unpack('<4Q', mem.bytes_at(RET, 32))
        need(words[0] & 0xFFFF == OK, 'order writer result %#x' % words[0])
        again = mem.bytes_at(words[2], words[3])
    return OK, b'', named, again


# --- cases ---------------------------------------------------------------------------------------------------------
def st(s):
    s = s.encode() if isinstance(s, str) else s
    return (bytes([0xA0 | len(s)]) if len(s) < 32 else bytes([0xD9, len(s)])) + s


def bn(b):
    return bytes([0xC4, len(b)]) + b if len(b) < 256 else b'\xc5' + struct.pack('>H', len(b)) + b


def arr(*a):
    return (bytes([0x90 | len(a)]) if len(a) < 16 else b'\xdc' + struct.pack('>H', len(a))) + b''.join(a)


def mp(*kv):
    return bytes([0x80 | len(kv)]) + b''.join(st(k) + v for k, v in kv)


def ints(b):
    return arr(*[bytes([x]) if x < 128 else bytes([0xCC, x]) for x in b])


def account(c):
    return st('0x' + ('%02x' % c) * 20)


CLOID = bytes(range(0xA0, 0xB0))
TOP = 2**63 - 1


def row(code=2, bits=1, asset=7, px=10**8, sz=5 * 10**7, trigger=None, cloid=False):
    flag = bits | code << 2 | (0x40 if cloid else 0)
    has = 4 <= code <= 7 if trigger is None else True
    return (struct.pack('>IQQB', asset, px, sz, flag) + (struct.pack('>Q', trigger or 12) if has else b'')
            + (CLOID if cloid else b''))


def order(group=0, builder=b'\0', rows=(row(),)):
    return b'\1' + struct.pack('>I', group) + builder + b''.join(rows)


def builder(kind, shares=0, fee=7):
    out = bytes([kind]) + bytes(range(20)) + struct.pack('>Q', fee)
    if kind == 3:
        out += bytes([shares]) + b''.join(bytes([i + 1] * 20) + struct.pack('>Q', 1000 + i) for i in range(shares))
    return out


NOOP = mp(('type', st('noop')))
SIG = (('r', st('0x1')), ('s', st('0x' + 'e7' * 32)), ('v', b'\x1b'))
FIELDS = (('signature_chain_id', st('0x66eee')), ('multi_sig_user', account(0x11)),
          ('signatures', arr(mp(*SIG), arr(*[v for _, v in SIG]))), ('outer_signer', account(0x22)),
          ('inner_custom_vec', bn(b'\0' + NOOP)))
LONG = mp(('type', st('multiSig')), ('signatureChainId', st('0x1')), ('signatures', arr(mp(*SIG))),
          ('payload', mp(('multiSigUser', account(1)), ('outerSigner', account(2)), ('action', NOOP))))


def record(fields=FIELDS):
    return b'\2' + mp(*fields)


def swap(i, v):
    return record([(k, v if i == j else x) for j, (k, x) in enumerate(FIELDS)])


def cases():
    yield from ((b'', p) for p in (0, 1))
    yield from ((bytes([k]) + tail, 1) for k in (3, 4, 127, 128, 255) for tail in (b'', NOOP))
    for body in (b'\0' + NOOP, b'\0' + NOOP + b'zz', b'\0' + LONG, b'\0', b'\0\xc1', b'\0' + NOOP[:-1]):
        yield from ((body, p) for p in (0, 1))
    # Compact orders: grouping, builder, row codes, boundaries, every prefix.
    for g in (0, 1, 2, 3, 4, 103, 10**8 + 2, 10**8 + 3, 10**8 + 4, 2**32 - 1):
        yield order(g), 0
    yield b'\1' + struct.pack('>I', 10**8 + 4), 1
    for b in [b'\0', builder(2), builder(3, 0), builder(3, 1), builder(3, 2), builder(1), builder(4), builder(255),
              builder(2, fee=2**64 - 1), builder(3, 255)]:
        yield order(1, b), 1
        yield order(1, b, ()), 1
    for code in range(16):
        for bits in (0, 1, 2, 3, 0x80):
            yield order(rows=[row(code, bits)]), 1
        yield order(rows=[row(code, 1, cloid=True)]), 1
    for f in ('px', 'sz', 'trigger'):
        for v in (0, 1, TOP - 1, TOP, TOP + 1, 2**64 - 1):
            yield order(rows=[row(5, 0, **{f: v})]), 1
    yield order(rows=[row(0, 0, px=TOP, sz=TOP)]), 1
    yield order(rows=[row(0, 0, sz=TOP)]), 1
    yield order(rows=[row(5, 0, px=TOP, sz=TOP, trigger=TOP)]), 1
    yield order(rows=[row(asset=2**32 - 1)] * 17), 1
    yield order(rows=[]), 1
    whole = order(103, builder(3, 2), [row(), row(7, 3, cloid=True)])
    yield from ((whole[:n], 1) for n in range(1, len(whole) + 1))
    # The MultiSig record.
    yield record(), 0
    yield record(), 1
    yield record(FIELDS[::-1]), 1
    yield b'\2' + arr(*[v for _, v in FIELDS]), 1
    yield b'\2' + arr(*[v for _, v in FIELDS[:4]]), 1
    yield b'\2' + arr(*[v for _, v in FIELDS], b'\1'), 1
    yield record(FIELDS) + b'xx', 1
    yield record(FIELDS[:4]), 1
    yield record(FIELDS + FIELDS[:1]), 1
    yield b'\2\xde\0\5' + record()[2:], 1
    for tail in (b'\5\1', b'\xcd\1\0\1', b'\xff\1', b'\xc0\1', b'\x80\1', b'\xc3\1', b'\xa1\xff\1', b'\xd0\0\1',
                 b'\xc4\1z\1', b'\0' + st('0x1'), b''):
        yield b'\2\x86' + record()[2:] + tail, 1
    for head in (lambda i: bytes([i]), lambda i: bytes([0xCC, i]), lambda i: bytes([0xD0, i]),
                 lambda i: bn(FIELDS[i][0].encode())):
        yield b'\2\x85' + b''.join(head(i) + v for i, (_, v) in enumerate(FIELDS)), 1
    for v in [b'\x91' * n + b'\1' for n in (1, 29, 30, 31)] + [b'\x81\1' * n + b'\1' for n in (30, 31)] + [
            b'\x91' * 30 + b'\x90', b'\x91' * 29 + b'\xd4\1\2', b'\x91' * 30 + b'\xd4\1\2', b'\xc1', b'\xa1\xff',
            b'\xc7\1\5\1', b'\xc4\5\1', b'\xc0']:
        yield b'\2\x86' + st('zz') + v + record()[2:], 1
    texts = ['0x', '', '0', '0x0', 'aBc', '0x066eee', '421614', '0X1', '0xg', '0x0x1', '0x ', '0x 1', '0x1 ', ' 1', '1 2',
             '12 34', '0x12\t34\r\n', '0x' + 'f' * 64, '0x' + '0' * 65, 'f' * 64, 'f' * 65, '0x' + '1' * 63]
    for v in [st(t) for t in texts] + [bn(b''), bn(b'\5'), bn(b'0x1'), bn(bytes(range(32))), bn(bytes(33)), arr(),
              arr(b'\1', b'\2'), ints(bytes(33)), arr(b'\xcd\1\0'), arr(b'\xff'), arr(b'\xd0\1'), arr(st('1')),
              b'\xa3\xff\xfe\xfd', b'\xda\0\0030x1', mp(), b'\xc3', b'\xc0', b'\xce\0\6\x6e\xee']:
        yield swap(0, v), 1
    for i in (1, 3):
        for v in [st('0x' + 'AB' * 20), st('ab' * 20), st('0X' + '11' * 20), st('0x' + '11' * 19), st('0x' + '11' * 21),
                  st('0x' + 'g1' * 20), bn(b'\x11' * 20), bn(b'\x11' * 19), bn(b'\x11' * 21), ints(b'\x11' * 20),
                  ints(b'\xee' * 20), ints(b'\1' * 19), ints(b'\1' * 21), st(b'\xff' * 20), st('a' * 20), b'\xc0',
                  bn(b'0x' + b'11' * 20), st('0x' + '12' * 19 + ' 3'), st('0x 1' + '12' * 19), st('0x' + ' ' * 40)]:
            yield swap(i, v), 1
    r, s, v = SIG
    lists = [arr(), bn(b''), st(''), b'\xc0', mp(), b'\xdd\0\0\0\1' + mp(*SIG), arr(*[mp(*SIG)] * 16),
             arr(mp(v, s, r)), arr(mp(*SIG, ('q', b'\xc0'))), arr(mp(*SIG, r)), arr(mp(r, s)), arr(arr(r[1], s[1])),
             arr(arr(r[1], s[1], v[1], b'\1')), arr(b'\x83\0' + r[1] + b'\1' + s[1] + b'\2' + v[1]),
             arr(b'\xc0'), arr(st('ab')), arr(bn(b'\1\2\3'))]
    lists += [arr(mp(*SIG, ('q', b'\x91' * n + b'\1'))) for n in (28, 29)]
    lists += [arr(mp(r, s, ('v', x))) for x in (b'\0', b'\x1c', b'\xcc\xff', b'\xcd\0\x1b', b'\xcd\1\0', b'\xff', b'\xd0\x1b',
              b'\xd1\0\x1b', b'\xcf' + bytes(7) + b'\x1b', b'\xd3' + b'\xff' * 8, b'\xc0', b'\xc3', st('27'), bn(b'\x1b'))]
    yield from ((swap(2, x), 1) for x in lists)
    for inner in (order(103, builder(3, 2), [row(), row(7, 3, cloid=True)]), record(), b'\0' + LONG, b'', b'\3',
                  b'\0' + NOOP + b'zz', order(rows=[row(0)]), order(rows=[row(4)[:-8]]), order()[:-1]):
        yield swap(4, bn(inner)), 1
    for x in (st(b'\0' + NOOP), ints(b'\0' + NOOP), ints(order()), arr(), arr(b'\0', b'\xcd\1\0'), b'\xc0', b'\1', mp()):
        yield swap(4, x), 1
    # Single-byte changes at fixed pseudorandom places.
    rng = random.Random(3912)
    seeds = [whole, record(), swap(4, bn(whole)), b'\2' + arr(*[v for _, v in FIELDS])]
    for _ in range(MUTATIONS):
        body = bytearray(rng.choice(seeds))
        body[rng.randrange(1, len(body))] = rng.randrange(256)
        yield bytes(body), 1


MUTATIONS = 500
PRIORITY = 10**8 + 1   # the first refused value


def generate(img):
    lines, seen, skipped = ['permit\tbody\ttag\tdetail\tnamed'], set(), []
    for body, permit in cases():
        if (body, permit) in seen:
            continue
        seen.add((body, permit))
        try:
            tag, detail, named, again = run(img, body, permit)
        except (X.EvidenceError, BASE.Fail) as error:
            # Float formatting and allocations over the harness limit; nothing is claimed for these.
            need(re.search(r'undecodable opcode|allocation of', str(error)), 'case %s: %s' % (body.hex(), error))
            skipped.append(body)
            continue
        if tag == OK and body[0] == 1:
            # Only bit 7 of a row flag is lost.
            same = [a ^ b for a, b in zip(again, body)] if len(again) == len(body) else None
            need(same is not None and set(same) <= {0, 0x80}, 'order writer differs for %s' % body.hex())
        lines.append('%d\t%s\t%#x\t%s\t%s' % (permit, body.hex(), tag, detail.hex(), named.hex()))
    return '\n'.join(lines) + '\n', skipped


def rows_alone(img):
    """0x3be5340 has two more rejections. The selector path sizes a row from its flag, so it cannot reach them."""
    def go(data, patches=None):
        m, _ = BASE.machine(img, patches)
        m.memory.put_bytes(SRC, data)
        m.run(ROW, {X.RDI: OUT, X.RSI: SRC, X.RDX: len(data)})
        return m.memory.read(OUT, 2)
    for data, want in ((row(), OK), (row() + b'\0', 0x86), (row(5)[:-8], 0x87), (row() + CLOID, 0x87), (row(5) + CLOID, 0x87)):
        need(go(data) == want, 'row %s: %#x' % (data.hex(), go(data)))
    print('row reader alone: 0x86 for a length outside 21, 29, 37, 45; 0x87 for a flag that disagrees with the length')


def controls(img):
    """A changed immediate must change the result of the case that depends on it."""
    for name, fn, old, new, body, want in (
            ('priority limit', ORDER, struct.pack('<I', PRIORITY), b'\1\0\0\0', order(103), 0xB5),
            ('price limit', ROW, struct.pack('<Q', TOP), b'\1\0\0\0\0\0\0\0', order(), 0x69)):
        code = BASE.text(img, fn, SIZES[fn])
        places = [fn + i for i in range(len(code)) if code.startswith(old, i)]
        need(places, 'immediate of the %s' % name)
        patch = {at + i: b for at in places for i, b in enumerate(new)}
        got = [run(img, body, 1, p)[0] for p in (None, patch)]
        need(got == [OK, want], 'control %s: %r' % (name, got))
        print('control %s at %s: %#x becomes %#x' % (name, ', '.join(map(hex, places)), *got))


def main():
    img = X.load_image()
    need(hashlib.sha256(img.blob).hexdigest() == TARGET, 'target digest')
    for va, size in SIZES.items():
        need(img.exact_fde(va)[1] - va == size, 'FDE size at %#x' % va)
    text, skipped = generate(img)
    path = HERE / 'vectors.tsv'
    if '--write' in sys.argv[1:]:
        path.write_text(text)
    need(path.read_text() == text, 'vectors.tsv differs')
    rows = [r.split('\t') for r in text.splitlines()[1:]]
    tags = {}
    for r in rows:
        tags[r[2]] = tags.get(r[2], 0) + 1
    print('%d bodies, %d not evaluated' % (len(rows), len(skipped)))
    print('results: ' + ', '.join('%s %d' % kv for kv in sorted(tags.items(), key=lambda kv: int(kv[0], 16))))
    rows_alone(img)
    controls(img)


if __name__ == '__main__':
    main()
