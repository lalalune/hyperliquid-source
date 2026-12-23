"""RE-010. Interpret the four linked frames at the return IP minus one."""
from pathlib import Path
import sys
from hashlib import sha256

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'key-unwind'))
from pads import (x, img, slots, base, buf, malloc, STACK, prepare, fragment,
                  outer, inline, vector, sort, data, metadata, ranges)

resume = 0x63f0a50
scratch = base + 0x14000
token = 0x123456789abcdef
# DWARF numbering differs from the trace engine for RBP and RSP.
regs = {3:x.RBX, 6:x.RBP, 12:x.R12, 13:x.R13, 14:x.R14, 15:x.R15}


def rules(start, pc, frame):
    cie = data(0x103d604, 32)
    assert cie[14:17] == bytes([1, 120, 16])  # code 1, data -8, RIP
    assert cie[25:28] == bytes([12, 7, 8])  # CFA = rsp + 8
    off = 8
    saved = {}
    loc = start
    it = iter(cie[28:] + frame[21:])

    def leb():
        value = 0
        for shift in range(0, 64, 7):
            b = next(it)
            value |= (b & 127) << shift
            if b < 128:
                return value
        raise ValueError

    for op in it:
        if op == 0:
            continue
        if op == 14:
            off = leb()
        elif 128 <= op < 192:
            saved[op-128] = -8 * leb()
        else:
            if op in (2, 3):
                loc += int.from_bytes(bytes(next(it) for _ in range(op-1)), 'little')
            else:
                assert 64 <= op < 128
                loc += op-64
            if loc > pc:
                break
    return off, saved


def context(r):
    return (r[x.RSP], *(r[i] for i in regs.values()))


def trial(entry, n, kind, corrupt=None):
    c, _ = prepare(list(range(n)), n//2, 0)
    m, r = c.memory, c.regs
    for i in regs.values():
        r[i] = 0xabc000 + i
    root = (STACK, *context(r)[1:])
    frees = []
    def alloc(cpu):
        r[x.RAX] = buf if r[x.RDI] == 32 else scratch
    def release(cpu):
        frees.append((r[x.RDI], r[x.RSI], r[x.RDX]))
    c.slots.update({malloc:alloc, slots[0x64df4a0]:release})
    c.calls[0x231e050] = c.calls[0x5963a10]
    c.real.update([vector, 0x294c650, sort, resume])
    for s in (0x64df4a0, 0x64e4e30):
        m.statics[s] = slots[s]

    def recover(a, ip, expected, ret):
        frame = frames[a]
        if corrupt and a == corrupt[0]:
            frame = bytearray(frame)
            frame[corrupt[1]] ^= corrupt[2]
        off, saved = rules(a, ip-1, frame)
        cfa = r[x.RSP] + off
        assert cfa == expected[0], 'CFA'
        for num, reg in regs.items():
            if num in saved:
                r[reg] = m.read(cfa+saved[num], 8)
        r[x.RSP] = cfa
        ra = m.read(cfa+saved[16], 8)
        assert ra == ret, 'RIP'
        assert context(r) == expected, 'nonvolatile'
        assert saved == pushes[a], 'slot provenance'
        print('recover', hex(a), hex(ip-1), off, saved, hex(ra), context(r))
        return ra

    def unwind(a, ip, expected, ret):
        pad, = [v for (l,h),v in tables[a].items() if l <= ip-1 < h]
        if not pad:
            print('no pad', hex(ip-1))
            return recover(a, ip, expected, ret)
        for i in (x.RCX,x.RDX,x.RSI,x.RDI,x.R8,x.R9,x.R10,x.R11):
            r[i] = x.POISON
        r[x.RAX] = token
        fragment(c, pad, (resume,), 25)
        assert r[x.RDI] == token
        resume_ip = c.pop()
        assert resume_ip-5 >= pad and data(resume_ip-5,1) == b'\xe8'
        print('pad', hex(ip-1), hex(pad), hex(resume_ip))
        return recover(a, resume_ip, expected, ret)

    separate = entry == outer
    if kind == 'sort':
        site = 0x5346ead if separate else 0x22c08a7
        fragment(c, entry, (site,), 100000)
        before = context(r)
        fragment(c, site, (0x4f3a488,), 100)
        ip = unwind(sort, 0x4f3a48d, before, site+6)
    else:
        site = ((0x5b89c42,0x5b89c6b) if separate else
                (0x22c07c6,0x22c07f2))[kind == 'reserve']
        if separate:
            fragment(c, entry, (0x5346e12,), 100)
            before = context(r)
            fragment(c, 0x5346e12, (site,), 500)
            ip = unwind(vector, site+5, before, 0x5346e17)
        else:
            fragment(c, entry, (site,), 500)
            ip = site+5
    unwind(entry, ip, root, 1)
    expected = [(scratch,8*n,0)] if n > 512 else []
    expected.append((buf,8*(1<<(n-1).bit_length()) if kind == 'sort' else 32,0))
    assert frees == expected
    print(hex(entry), kind, n, frees)


print('RE-010 #3919 #115', sha256(img.blob).hexdigest())
tables = {a:ranges(a) for a in (outer,inline,vector,sort)}
frames = {a:metadata(a)[0] for a in tables}
pushes = {}
for a in tables:
    pc = a
    slots_used = {16:-8}
    while (row := x.decode(data, pc)).op == 'push':
        num, = [n for n, reg in regs.items() if reg == row.a[1]]
        slots_used[num] = -8*(len(slots_used)+1)
        pc = row.next
    pushes[a] = slots_used
    print('pushes',hex(a),data(a,pc-a).hex(),slots_used)
for entry in (outer, inline):
    for kind, lengths in [('predicate',[4]),('reserve',[5]),('sort',[63,512,513,514])]:
        for n in lengths:
            trial(entry,n,kind)
for a, frame in frames.items():
    for index, reason in [(frame.index(b'\x83',21)+1,'nonvolatile'),
                          (frame.rindex(b'\x0e')+1,'CFA')]:
        try:
            trial(inline if a == inline else outer, 5 if a == vector else 513,
                  'reserve' if a == vector else 'sort', (a,index,2 if reason == "nonvolatile" else 1))
        except AssertionError as e:
            assert str(e) == reason
            print('detected',hex(a),index,frame[index],frame[index]^(2 if reason == "nonvolatile" else 1),reason)
        else:
            raise AssertionError('undetected frame change')

# At 513 keys the old stack value at CFA-56 aliases the RBX value.
try:
    trial(outer,513,'sort',(sort,41,1))
except AssertionError as e:
    assert str(e) == 'slot provenance'
    print('detected equal-value wrong slot RBX -56 instead of -48')
else:
    raise AssertionError('missed alias')
