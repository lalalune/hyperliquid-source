"""Check deficit call-site ranges and landing instructions. MIT."""
import json
import sys
from pathlib import Path

base = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(base/'linked-extension'))
from extend import images, decode, require, v


def sites(body, data):
    require(data[:2] == b'\xff\x9b' and data[2]+3 == len(data) and data[3] == 1, 'header')
    require(data[4] < 128 and data[5+data[4]:7+data[4]] == b'\x7f\0', 'action')
    table = iter(data[5:5+data[4]])
    def read(first):
        out = first & 127
        shift = 7
        while first & 128:
            first = next(table)
            out |= (first & 127) << shift
            shift += 7
        return out
    ins = decode(body, 0)
    calls = {a: i for a, i in ins.items() if i.mnemonic == 'call'}
    ranges, mapped = [], {}
    last = 0
    for first in table:
        start = read(first)
        end = start + read(next(table))
        pad = read(next(table))
        action = read(next(table))
        require(last <= start < end and start in ins and (end in ins or end == len(body)), 'range')
        require(pad in ins and action in (0, 1) and (pad or not action), 'landing')
        ranges.append([start, end, pad, action])
        for a, i in calls.items():
            if start <= a+i.size-1 < end:
                require(a >= start and a not in mapped, 'split call')
                mapped[a] = [pad, action]
        last = end
    return ranges, {a: mapped.get(a) for a in calls}


def walk(body, pad, terminals):
    ins = decode(body, 0)
    paths = []
    def follow(pc, visited, calls):
        require(pc not in visited and pc in ins, 'pad path')
        i = ins[pc]
        seen = visited | {pc}
        if i.mnemonic == 'call':
            calls = calls + [pc]
            if pc in terminals:
                paths.append(calls)
                return
        if i.mnemonic.startswith('j'):
            follow(i.operands[0].imm, seen, calls)
            if i.mnemonic == 'jmp':
                return
        follow(pc+i.size, seen, calls)
    follow(pad, set(), [])
    return sorted(paths)


def run():
    s, t, _, _ = images()
    packet = json.loads((base/'linked-extension/layout.json').read_text())
    require(v.digest(s.img) == packet['elf'], 'linked digest')
    out = dict(target=v.SHA, elf=packet["elf"])
    for key in ('extend', 'fold'):
        row = packet['rows'][key]
        pair = []
        for im, side in ((s, 'source'), (t, 'target')):
            a = row[side]['start']
            frame = im.frames[a]
            body = im.read('.text', a, frame['end']-a)
            require(body.hex() == row['code'][side] and frame == row[side], 'body')
            p = frame['lsda']
            data = im.read('.gcc_except_table', p, 3+im.read('.gcc_except_table', p, 3)[2])
            ranges, calls = sites(body, data)
            terminals = (0x353, 0x358) if key == 'extend' else (0x235, 0x24e)
            paths = {pad: walk(body, pad, terminals) for _, _, pad, _ in ranges if pad}
            pair.append((data, ranges, calls, paths))
        require(pair[0] == pair[1], 'LSDA comparison')
        unchanged = []
        for i in range(len(data)):
            try:
                alt = sites(body, v.flip(data, i))
            except (ValueError, IndexError, StopIteration):
                continue
            if alt == (ranges, calls):
                unchanged.append(i)
        require(len(calls) == (17 if key == 'extend' else 8), 'call count')
        require(len(unchanged) == (3 if key == 'extend' else 2), 'mutation result')
        raw = {hex(a+i): bytes(ins.bytes).hex() for i, ins in decode(body, 0).items()
               if i in calls or i in paths}
        out[key] = dict(raw=raw, start=hex(a), lsda=hex(p), unchanged_offsets=unchanged,
                        paths={hex(a+pad): [[hex(a+pc) for pc in path] for path in seq]
                               for pad, seq in paths.items()}, data=data.hex(), ranges=ranges, calls={hex(a+i): [hex(a+x[0]) if x[0] else None, x[1]]
                        if x else None for i,x in calls.items()})
    return out


if __name__ == '__main__':
    print(json.dumps(run(), indent=2))
