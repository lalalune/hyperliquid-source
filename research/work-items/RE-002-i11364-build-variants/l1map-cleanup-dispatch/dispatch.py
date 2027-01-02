"""Static #115 landing pad and post-ThinLTO relocation comparison."""
import sys
from pathlib import Path
import json
import struct
import capstone as cs

HERE = Path(__file__).resolve().parent
FRAMES = HERE.with_name('l1map-visitor-frames')
sys.path.insert(0, str(FRAMES))
from frames import u, OUT, digest, SOURCE

PANIC = '_RNvNtCsgEmfK2I1SDS_4core9panicking16panic_in_cleanup'
NEXT = PANIC.split('16panic')[0] + '26panic_nounwind_nobacktrace'
FMT = PANIC.split('16panic')[0] + '18panic_nounwind_fmt'


def pc(code, addr, field):
    return addr + field + 4 + struct.unpack_from('<i', code, field)[0]


def visitors(t):
    rows = {r['start']: r for r in json.loads((SOURCE/'census.json').read_bytes())['windows']}
    log = (FRAMES/'frames.log').read_bytes()
    assert digest(log) == '45fb516e4c39c0baf0053c708ab3419ef72eb46ca2af01d424e594ec5e3e6e04'
    records = [json.loads(line) for line in log.splitlines()[1:-1]]
    index = {}
    for path in sorted(OUT.glob('*.alt_state_decode*-*.rcgu.o.rcgu.o')):
        obj = u.Object(path.read_bytes())
        for names, sec, off, size in obj.functions():
            index.setdefault(tuple(names), []).append((obj, sec, off, size))
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    for r in records:
        a = int(r['start'], 16)
        row = rows[a]
        f = t.frame(a)
        code = t.body(a, f['range'])
        assert digest(code) == row['target_body_sha256']
        ins = {i.address-a: i for i in md.disasm(code, a)}
        assert sum(i.size for i in ins.values()) == len(code)
        candidates = []
        for names in r['symbols']:
            found = False
            for obj, sec, off, size in index[tuple(names)]:
                body, fields = obj.body(sec, off, size)
                if digest(body) != row['body_sha256']:
                    continue
                assert u.same_code(body, fields, code)
                h = obj.frame(sec, off)
                assert f['lsda'] == h['lsda'] and f['sites'] == h['sites']
                assert f['filters'] == h['filters']
                rel = {x-off: (k, obj.symbol(sym), add)
                       for x, (k, sym, add) in obj.relocations(sec).items()
                       if off <= x < off+size}
                candidates.append((body, rel))
                found = True
            assert found
        yield a, f, code, ins, candidates


def helper(t, obj, symbol, va, data, dest):
    (sec, off, n), = [(s, o, n) for names, s, o, n in obj.functions() if symbol in names]
    h, f = obj.frame(sec, off), t.frame(va)
    assert h['range'] == n == f['range'] and u.cause(h, f) == 'equal'
    assert h['lsda'] is None and f['lsda'] is None
    i, pos, end, (cie, _), _ = obj._sites[sec, off]
    body, fields = obj.body(sec, off, n)
    code = t.body(va, n)
    rel = obj.relocations(sec)
    assert off == 0 and sorted(rel) == [data, n-4]
    assert u.same_code(body, fields, code)
    assert not u.same_code(body, fields, bytes([code[0]^1])+code[1:])
    k, sym, add = rel[n-4]
    assert (k, obj.symbol(sym), add) == (9, dest, -4)
    slot = pc(code, va, n-4)
    callee = int(t.slots[slot], 16)
    print(symbol, hex(va), body.hex(), code.hex(), 'got', hex(slot), hex(callee))
    print('object', cie.hex(), obj.section(i)[pos:end].hex(),
          'target', *(t._record_bytes(f[x]).hex() for x in ('cie_va','fde')))
    k, sym, add = rel[data]
    assert k == 2
    _, _, section, value, _ = obj.syms[sym]
    at = value + add + 4
    assert at >= 0
    ptr = pc(code, va, data)
    print('data', hex(ptr), obj.section_name(section), at)
    if symbol == PANIC:
        msg = obj.section(section)[at:at+36]
        address = t._offset('.rodata', ptr)
        assert msg == t.data[address:address+36] == b'panic in a destructor during cleanup'
        assert msg != t.data[address+1:address+37]
        print('message', msg.hex())
    return callee


def main():
    if not __debug__:
        raise RuntimeError('enable assertions')
    t = u.load_target()
    print(u.SHA256, cs.__version__)
    path, = sorted(OUT.glob('*.core-*.rcgu.o.rcgu.o'))
    obj = u.Object(path.read_bytes())
    print(path.name, digest(path.read_bytes()))
    assert t.slots[0x64df4c0] == '0x1680cab'
    assert helper(t, obj, PANIC, 0x1680cab, 7, NEXT) == 0x1680e40
    helper(t, obj, NEXT, 0x1680e40, 15, FMT)
    frames, pads = set(), set()
    total = 0
    for a, f, code, ins, candidates in visitors(t):
        for s, n, p, action in f['sites'] or []:
            if not action:
                continue
            assert tuple(f['filters'][action]) == (-1,) and p in ins
            call, = [x for x, i in ins.items() if s <= x < s+n and i.mnemonic == 'call']
            assert call + ins[call].size <= s+n
            raw = code[p:p+6]
            assert raw[:2] == b'\xff\x15' and ins[p].size == 6
            assert pc(raw, a+p, 2) == 0x64df4c0
            assert pc(raw[:2]+bytes([raw[2]^8])+raw[3:], a+p, 2) != 0x64df4c0
            for body, rel in candidates:
                assert body[p:p+6] == b'\xff\x15'+bytes(4)
                assert rel[p+2] == (9, PANIC, -4)
            print(hex(a), s, n, action, hex(a+call), ins[call].bytes.hex(), hex(a+p), raw.hex())
            frames.add(a)
            pads.add(a+p)
            total += 1
    print('frames sites distinct_pads', len(frames), total, len(pads))
    assert (len(frames), total) == (96, 224)


if __name__ == '__main__':
    main()
