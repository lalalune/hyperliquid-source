"""Interpret only pinned #115 instructions through the parent scripted boundaries."""
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
import verify as V

X = V.X
X.HEAP_SIZE = 12 << 20
image = X.load_image()
rel = image.relative()
print("listener body", list(map(hex, image.exact_fde(0x2b698f0))))
for slot in (0x64e1358, 0x64e0ae8, 0x64e0990):
    print(hex(slot), hex(rel[slot]))


def case(reader, timed, parts, patch=None):
    run = V.Run(image, reader, dict(time_header=timed, desc="race", limit=4000001), patch)
    mem = run.m.memory
    mem.statics[0x64f01a8] = mem.statics[0x64f0198] = 0
    run.m.slots[rel[0x64e0990]] = lambda cpu: mem.put_bytes(cpu.regs[X.RDI], bytes(12))
    run.m.slots[rel[0x64e0ae8]] = lambda cpu: None
    trace = []
    for data, pending, expired in parts:
        events = [('d', data)] if data else []
        if pending:
            events.append(('p', None))
        poll = run.poll(events, expired)
        result = poll['result']
        if result and result[0] == 'ok':
            assert bytes.fromhex(result[1]) == b'a' * (len(result[1]) // 2)
            result = ('ok', len(result[1]) // 2)
        trace.append((poll['reads'], poll['requested'], run.timer_polls,
                      getattr(run, 'durations', []).copy(), result))
    return trace


small = bytes.fromhex(V.frame(2, 0))
large = bytes.fromhex(V.frame(4000001, 0)) + b'a' * 3999999
cases = {
    'untimed': (False, [(small[:3], True, True)]),
    'header_partial': (True, [(small[:3], True, True)]),
    'header_ready': (True, [(small[:3], True, False), (small[3:] + b'aa', False, True)]),
    'body_partial': (True, [(small, True, False), (b'a', True, True)]),
    'body_ready': (False, [(small + b'a', True, False), (b'a', False, True)]),
    'tail_partial': (True, [(large, True, False), (b'a', True, True)]),
    'tail_ready': (True, [(large, True, False), (b'a', True, False), (b'a', False, True)]),
}
for reader, site in [('rpc', 0x5ab43f6), ('listener', 0x2b78946)]:
    print(reader, list(map(hex, image.exact_fde(V.READERS[reader]['entry']))))
    for name, args in cases.items():
        print(reader, name, case(reader, *args), flush=True)
    assert image.blob[image.offset(site)] == 0x84
    control = case(reader, *cases['header_partial'], {site: 0x85})
    assert control == case(reader, *cases['untimed'])
    print(reader, 'inverted', hex(site), control)
