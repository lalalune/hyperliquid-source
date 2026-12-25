"""Corruption controls of closure.py: each puts one defect into what the measurement reads and names the point that must report it."""
import copy
import struct

import closure


def main():
    world = closure.World()
    support = closure.supports()
    start_list = world.counted
    whole = closure.measure(world, support)[2]
    # A window with a direct call, a GOT operand and a data operand keeps each control to one function.
    start, end, why = next(r for r in start_list if r[0] == 0x4773b90)
    world.counted = [(start, end, why)]
    clean = closure.measure(world, support)[2]
    # The control function names two panic Locations whose content no packet recorded. The controls count what they add.
    before = {p: {k: set(v) for k, v in r['open'].items()} for p, r in clean['points'].items()}
    row, = world.code[start]
    body = world.image.read(start, end - start)
    operands, _ = closure.engine.decode(body, start)

    def field(want):
        for off, (form, after, _) in sorted(operands.items()):
            if form in ('rip', 'branch'):
                va = start + after + struct.unpack_from('<i', body, off)[0]
                to, kind = closure.destination(world, va)
                if not start <= va < end and want(world.image.section(va), kind):
                    return off, va, to
        raise SystemExit('no such operand')

    def expect(name, point, reason=''):
        got = closure.measure(world, support)[2]['points'][str(point)]['open']
        new = [k for k, v in got.items() if len(v) > len(before[str(point)].get(k, ()))]
        if not new or reason not in ' '.join(new):
            raise SystemExit('control accepted: ' + name)
        print('refused at point %d: %s (%s)' % (point, name, ', '.join(new)))

    def patched(off, value):
        world.image.patch = start + off, value
        world.image._copies.clear()

    def restore():
        world.image.patch = None
        world.image._copies.clear()

    # 1: extents
    world.counted = [(start, end + 1, why)]
    expect('a function one byte longer than its unwind entry', 1, 'extent')
    world.counted = [(start, end, why)] * 2
    expect('a function counted twice', 1, 'twice')
    world.counted = [(start, end, why)]
    del world.code[start]
    expect('a function without a window', 1, 'no single registered window')
    world.code[start] = [row]
    world.spans.insert(0, (start - 8, start + 8))
    world.spans.sort()
    expect('a second window over its first bytes', 1, 'overlaps')
    world.spans.remove((start - 8, start + 8))

    # 2: bodies
    read, call = world.body, field(lambda section, kind: section == '.text' and kind == 'function')
    world.body = lambda w: bytes([read(w)[0] ^ 1]) + read(w)[1:] if w is row else read(w)
    expect('one changed byte in the registered body', 2)
    world.body = read

    # 2 and 7: builds
    world.builds[start] = {'kind': 'an edited library source', 'flags': '-inline-threshold=1'}
    expect('a body that needs an edited library', 2, 'edited library')
    world.builds[start] = {'kind': 'a library release that #115 contradicts', 'flags': ''}
    expect('a body that needs another library release', 2, 'contradicts')
    world.builds[start] = {'kind': 'an edited library source', 'flags': '-inline-threshold=1'}
    expect('a flag that the row does not name', 7, 'build not named')
    del world.builds[start]

    # 3 and 4: operands and code destinations
    old = struct.unpack_from('<i', body, call[0])[0]
    patched(call[0], struct.pack('<i', old + 1))
    expect('a call moved by one byte', 3, 'inside of a function')
    expect('a call moved by one byte', 4, 'inside a function')
    restore()
    fields = world.compiled_fields
    world.compiled_fields = lambda w, ops: {**fields(w, ops), call[0]: {'offset': call[0], 'kind': 9}}
    expect('a call recorded as a GOT load', 3, 'cannot hold')
    world.compiled_fields = lambda w, ops: {**fields(w, ops), call[0] + 1: {'offset': call[0] + 1, 'kind': 4}}
    expect('a recorded field one byte off', 3, 'not an operand')
    world.compiled_fields = fields
    slot = field(lambda section, kind: section == '.got' and kind == 'function')
    old = struct.unpack_from('<i', body, slot[0])[0]
    patched(slot[0], struct.pack('<i', old + 4))
    expect('a GOT operand moved by half a slot', 4, 'GOT slot')
    restore()
    kept = world.code.pop(call[2])
    expect('the window of a callee removed', 4, 'without a window')
    world.code[call[2]] = [dict(kept[0], comparison_mode='extent-mismatch')]
    expect('the window of a callee with another size', 4, 'another size')
    world.code[call[2]] = kept
    names = closure.NAMES_OF_SEVERAL
    two = [off for off, (form, after, _) in sorted(operands.items()) if form == 'branch'
           and closure.destination(world, start + after + struct.unpack_from('<i', body, off)[0])[1] == 'function'
           and not start <= start + after + struct.unpack_from('<i', body, off)[0] < end]
    bodies = {off: closure.destination(world, start + operands[off][1] + struct.unpack_from('<i', body, off)[0])[0] for off in two}
    other = next(o for o in two if world.image.starts[bodies[o]] != world.image.starts[bodies[two[0]]])
    world.compiled_fields = lambda w, ops: {**fields(w, ops), **{o: {'offset': o, 'kind': 4, 'symbol': '_ZN5model4same17h0123456789abcdefE'} for o in (two[0], other)}}
    expect('one compiled name on calls of two different functions', 3, 'one compiled name')
    world.compiled_fields = fields

    # 5: data
    data = field(lambda section, kind: kind == '.rodata')
    all_data = world.data, world.data_at
    world.data = [w for w in world.data if not w['address'] <= data[2] < w['address'] + w['size']]
    world.data_at = [w['address'] for w in world.data]
    expect('the data window of a constant removed', 5, 'no data window')
    world.data, world.data_at = all_data

    logs, open_packet = world.logs, 'packet never rebuilt from start to end'
    for world.logs, want in (({}, False), ({p: '' for p in logs}, True), ({p: '%d recorded sections rebuilt equal\n' % (n - 1) for p, n in world.sections.items()}, True),
                             ({p: '%d recorded sections rebuilt equal\n' % n for p, n in world.sections.items()}, False)):
        if (open_packet in closure.measure(world, support)[2]['points']['5']['open']) != want:
            raise SystemExit('control accepted: a data packet without a full rebuild')
    print('refused at point 5: a data packet without a rebuild, and one with a section less')
    world.logs = logs
    if closure.site('/x/z_vendor/tokio/src/runtime/park.rs', 258, 14) != 'unwrap();' or closure.site('/x/z_vendor/tokio/src/runtime/park.rs', 257, 14):
        raise SystemExit('control accepted: a library Location one line off')
    print('refused at point 5: a library Location one line off')

    # Support: a destination that only a compiled object names loses it when that object names another place.
    base = closure.measure(world, support)[2]['support_of_these_operands']
    bindings, world.bindings = world.bindings, {k: ('0x1', p) for k, (_, p) in world.bindings.items()}
    if closure.measure(world, support)[2]['support_of_these_operands'].get('read, nothing else', 0) <= base.get('read, nothing else', 0):
        raise SystemExit('control accepted: compiled objects that name other places')
    world.bindings = bindings
    print('refused: support by compiled objects that name other places')

    # 6: unwind
    verdict = world.equal[start]
    world.equal[start] = dict(verdict, record='0' * 16)
    expect('an unwind verdict for another record', 6)
    del world.equal[start]
    expect('no unwind verdict', 6)
    world.equal[start] = verdict

    # 3 and 5: a thread-local operand and a constant whose compiled record is gone
    tls = next(r for r in start_list if r[0] == 0x4e45700)
    world.counted = [tls]
    load, plain_result = world.load, closure.measure(world, support)[2]
    before = {p: {k: set(v) for k, v in r['open'].items()} for p, r in plain_result['points'].items()}
    world.load = lambda *_: False
    expect('a thread-local operand without the compiled load', 3, 'thread-local')
    world.load = load
    audit = dict(world.audit)
    known = next(k for k, v in audit.items() if k[0] == tls[0] and v == 'equal')
    del world.audit[known]
    expect('an operand whose compiled content is not recorded', 5, 'without recorded compiled content')
    world.audit = {**audit, known: 'differs'}
    expect('an operand whose compiled object names a stand-in', 5, 'stand-in')
    world.audit = audit

    # 5: a Location whose position no laid out source has
    user = next(r for r in start_list if r[0] == 0x5ab2680)
    world.counted, laid_out = [user], world.laid_out
    plain_result = closure.measure(world, support)[2]
    before = {p: {k: set(v) for k, v in r['open'].items()} for p, r in plain_result['points'].items()}
    world.laid_out = set()
    expect('a Location without the source at its position', 5, 'only a probe compiled')
    world.laid_out = laid_out
    world.counted = [(start, end, why)]

    # The comparison with the committed files reports a point that gets worse.
    worse = copy.deepcopy(whole)
    worse['points']['4'] = dict(worse['points']['4'], passes=False, open={'function without a window': ['0x1']})
    if closure.worse(whole, whole) or len(closure.worse(whole, worse)) != 1:
        raise SystemExit('control accepted: a point that got worse')
    print('refused: a measurement that is worse than the committed one')
    if closure.measure(world, support)[2] != clean:
        raise SystemExit('a control was not undone')
    print('all controls refused, clean measurement unchanged')
    return 0
