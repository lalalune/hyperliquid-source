"""Cross-check the three tagged #115 paths, the signing map and short writes."""
import argparse
import struct
from multisig_placement import HERE, START
from signature_replay import ACT, OUT, RDI, RSI, RDX, SHA, SUCCESS, TARGET, Writer, model, need

# Outer function -> sequence, element, embedded Action.
ROUTES = {
    0x2d45780: (0x2272fc0, 0x2dd2be0, 0x2bce570),
    0x4d91dd0: (0x527bc60, 0x53d7120, 0x4d84400),
    START['tagged']: (0x419f340, 0x46e1500, 0x36b1600),
    START['bare']: (0x419f340, 0x46e1500, 0x36b1600),
}


def probe(writer, entry, named, count, capacity, fail=0):
    cpu = writer.cpu
    mem = cpu.memory
    mem.reset(0x40000)
    cpu.seen.clear()
    writer.heap = model.HEAP_BASE + 0x20000
    writer.requests = []
    writer.fail = fail
    vec = writer.vec = ACT + 0x600
    ser, tag, data = ACT + 0x500, ACT + 0x700, model.HEAP_BASE
    buf = data + 0x10000 if capacity else 1
    child = ACT + 0x100
    mem.put_bytes(child, struct.pack('<Q', 0x86)+bytes(232))
    records = [bytes(range(64))+bytes([127+i]) for i in range(count)]
    mem.put_bytes(data, b''.join(x+b'\x55'*7 for x in records))
    mem.put_bytes(ACT, struct.pack('<4Q', count, data, count, child)+bytes(range(40))+bytes(range(32)))
    mem.put_bytes(ser, struct.pack('<Q5B', vec, 0, 0, 0, named, 0))
    mem.put_bytes(vec, struct.pack('<3Q', capacity, buf, 0))
    mem.put_bytes(tag, struct.pack('<9Q', tag+80, 6, tag+86, 8, tag+94, 4, tag+98, 8, ser))
    mem.put_bytes(tag+80, b'ActionMultiSigtypemultiSig')
    mem.put_bytes(OUT, b'\xcc'*32)
    cpu.run(entry, {RDI: OUT, RSI: ACT, RDX: ser if entry == START['bare'] else tag})
    ptr, cap, length = writer.state()
    res = struct.unpack('<3Q', mem.bytes_at(OUT, 24))
    if res[0] == SUCCESS:
        res = res[:1]
        parent, element, action = ROUTES[entry]
        need(parent in cpu.seen and (element in cpu.seen) == bool(count), 'wrong signature path')
        need(action in cpu.seen, 'missing nested action')
        if entry in (START['bare'], START['tagged']):
            need(START['payload'] in cpu.seen, 'missing payload')
    return mem.bytes_at(ptr, length) if length else b'', res, cap, writer.requests


def capture(image):
    writer = Writer(image)
    vectors = ['named\tcount\ttagged_hex\tbare_hex']
    failures = ['tagged\tnamed\tcapacity\twritten\trequested\terror_word0\terror_word1\terror_word2']
    calls = 0
    for named in (0, 1):
        for count in (0, 1, 2, 15, 16):
            results = {entry: probe(writer, entry, named, count, 0) for entry in ROUTES}
            need(all(r[1] == (SUCCESS,) for r in results.values()), 'unexpected encoding failure')
            tagged = results[START['tagged']]
            bare = results[START['bare']]
            need(all(r == tagged for entry, r in results.items() if entry != START['bare']),
                 'different tagged encoding or growth')
            key = b'\xa4type' if named else b''
            need(tagged[0] == bytes([bare[0][0]+1])+key+b'\xa8multiSig'+bare[0][1:], 'tag')
            vectors.append(f'{named}\t{count}\t{tagged[0].hex()}\t{bare[0].hex()}')
            if count != 2:
                continue
            for is_tagged, expected in [(0, bare[0]), (1, tagged[0])]:
                routes = [a for a in ROUTES if (a != START['bare']) == bool(is_tagged)]
                for cap in range(len(expected)+1):
                    traces = [probe(writer, a, named, count, cap, 1) for a in routes]
                    calls += len(traces)
                    need(all(t == traces[0] for t in traces), f'path disagreement at {named}, {cap}')
                    prefix, status, end, requests = traces[0]
                    need(prefix == expected[:len(prefix)] and end == cap, 'partial output')
                    if cap == len(expected):
                        need(prefix == expected and status == (SUCCESS,) and not requests, 'exact fit')
                        continue
                    need(len(requests) == 1 and requests[0][0] == len(prefix) and
                         requests[0][1] > cap and status in ((1 << 63, 0, 0x2600000003),
                                                          (1 << 63, 1, 0x2600000003)),
                         'short buffer status')
                    fields = [is_tagged, named, cap, len(prefix), requests[0][1], *map(hex, status)]
                    failures.append('\t'.join(map(str, fields)))
    return {'wrappers.tsv': '\n'.join(vectors)+'\n', 'growth.tsv': '\n'.join(failures)+'\n'}, calls


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    files, calls = capture(model.load_image(TARGET, SHA))
    for path, text in files.items():
        if args.write:
            (HERE/path).write_text(text)
        need((HERE/path).read_text() == text, 'drift in '+path)
    print('40 wrapper calls,', calls, 'capacity probes including four exact fits per mode')
