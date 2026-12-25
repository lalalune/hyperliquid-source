"""Static checkpoint scanner call-site tables and landing continuations."""
import json
from pathlib import Path
import sys
import capstone

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'vector-unwind'))
from compare import capture, call, digest, body, read, resolve
from fde_extents import eh_frame_records


def decode(raw, ins, size):
    assert raw[:2] == b'\xff\x9b'
    cursor = 2

    def uleb():
        nonlocal cursor
        value = 0
        for shift in range(0, 35, 7):
            byte = raw[cursor]
            cursor += 1
            value |= (byte & 127) << shift
            if byte < 128:
                return value
        raise ValueError('ULEB too long')

    length = uleb()
    assert length + cursor == len(raw) and uleb() == 1
    count = uleb()
    end = cursor + count
    rows = []
    last = 0
    while cursor < end:
        lo, n, pad, action = (uleb() for _ in range(4))
        hi = lo + n
        assert last <= lo < hi <= size and lo in ins and (hi in ins or hi == size)
        assert pad in ins and action in (0, 1) and (pad or not action)
        last = hi
        rows.append((lo, hi, pad, action))
    assert cursor == end and raw[end:] == b'\x7f\0'+bytes(len(raw)-end-2)
    return rows


def paths(ins, pc, base, sites):
    # Follow both capacity branches. Ignore a second unwind inside cleanup.
    i = ins[pc]
    nxt = pc+i.size
    if i.mnemonic == 'jmp':
        return paths(ins, i.operands[0].imm, base, sites)
    if i.mnemonic == 'je':
        return paths(ins, i.operands[0].imm, base, sites) + paths(ins, nxt, base, sites)
    if i.mnemonic == 'call':
        if pc in sites:
            label = sites[pc]['role']
            if label == 'resume':
                return [(label,)]
        elif i.bytes[:2] == b'\xff\x15':
            slot = resolve(i.bytes, base+pc, 2)
            label = {0x64df4a0: 'free', 0x64df4c0: 'abort'}[slot]
            if label == 'abort':
                return [(label,)]
        else:
            assert i.op_str == 'qword ptr [rax]'
            label = 'indirect'
        return [(label,)+tail for tail in paths(ins, nxt, base, sites)]
    assert i.mnemonic in ('mov', 'lea', 'test', 'xor', 'shl')
    return paths(ins, nxt, base, sites)


def scan(node, rec, frame, md):
    base = rec['start']
    code = body(node, base)
    assert digest(code) == rec['sha256'] and base+len(code) == rec['end']
    ins = {i.address:i for i in md.disasm(code, 0)}
    assert sum(i.size for i in ins.values()) == len(code)
    sites = {r['site']-base:r for r in rec['sites']}
    assert set(sites) == {p for p,i in ins.items() if i.bytes[0] == 0xe8 and i.mnemonic == 'call'}
    loc = frame['lsda']
    raw = read(node, loc, 156 if len(code) == 2960 else 200)
    rows = decode(raw, ins, len(code))
    print('scan', hex(base), hex(base+len(code)), digest(code), 'FDE', hex(frame['fde']),
          'LSDA', hex(loc), raw.hex(), 'regions', len(rows))
    for off in (0, 2, 4, 5, len(raw)-1):
        bad = bytearray(raw)
        bad[off] ^= 1
        try:
            decode(bad, ins, len(code))
        except (AssertionError, IndexError, ValueError):
            continue
        raise ValueError('accepted corrupt table')
    for lo, hi, pad, act in rows:
        calls = [hex(base+p) for p,i in ins.items() if lo <= p < hi and i.mnemonic == 'call']
        chain = paths(ins, pad, base, sites) if pad else []
        print('range', hex(base+lo), hex(base+hi), hex(base+pad) if pad else '-', act, calls, chain)
    assert len(rows) == (25 if len(code) == 2960 else 32)
    assert node.relative()[0x64df4c0] == 0x1680cab
    hits, paths_drop, directory = 'accepted vector cleanup', 'path vector cleanup', 'directory set cleanup'
    full = (hits, paths_drop, directory, 'resume')
    messages = iter([('resume',), full, full[1:]])
    for pc, site in sites.items():
        call(node, base+pc, site['target'])
        matched = [(pad, act) for lo, hi, pad, act in rows if lo <= pc+4 < hi]
        role = site['role']
        if role in (hits, paths_drop):
            assert not matched
        elif role == 'resume':
            assert matched == [(0, 0)]
        else:
            [(pad, action)] = matched
            assert pad and action == int(role == directory)
            expected = {'clone': full[2:], 'split': full, 'marker': full,
                        'tree release': full[3:], directory: ('abort',)}
            want = next(messages) if role == 'message' else expected[role]
            actual = paths(ins, pad, base, sites)
            assert {tuple(v for v in chain if v != 'free') for chain in actual} == {want}
            assert (want == ('abort',)) or (want in actual and len(actual) >= 2)
        print('direct', hex(base+pc), site['role'], matched,
              paths(ins, matched[0][0], base, sites) if matched and matched[0][0] else [])
    assert next(messages, None) is None
    first = min(p for _,_,p,_ in rows if p)
    print('tail', hex(base+first), code[first:].hex())
    return raw


def main():
    print(sys.version.split()[0], 'capstone', capstone.__version__)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    node = capture()
    records = json.loads((ROOT/'records.json').read_text())['scans']
    frames = {f['start']:f for f in eh_frame_records(node.blob, node.sections)[1]
              if f['start'] in {0x25d3f20, 0x59ffa30, 0x4468e30}}
    a, b, c = [scan(node, rec, frames[rec['start']], md) for rec in records]
    assert a == b != c


if __name__ == '__main__':
    main()
