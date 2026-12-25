"""Corruption controls of closure.py: each puts one defect into what the measurement reads and names the point that must report it."""
import copy
import struct

import closure


def main():
    world = closure.World()
    support = closure.supports()
    start_list = world.counted
    whole = closure.measure(world, support)[2]
    # One function with a direct call, a GOT operand, a constant and a jump table of known length keeps each control small.
    for start, end, why in start_list:
        if len(world.code.get(start, ())) != 1 or not 500 < end - start < 9000:
            continue
        world.counted = [(start, end, why)]
        clean = closure.measure(world, support)[2]
        body = world.image.read(start, end - start)
        operands, listing = closure.engine.decode(body, start)
        reach = {off: start + after + struct.unpack_from('<i', body, off)[0] for off, (form, after, _) in operands.items() if form in ('rip', 'branch')}
        tables = [off for off, va in sorted(reach.items()) if world.image.section(va) == '.rodata' and closure.engine.table_bound(listing, off)[1]]
        called = {world.image.starts[closure.destination(world, va)[0]] for off, va in reach.items()
                  if operands[off][0] == 'branch' and not start <= va < end and closure.destination(world, va)[1] == 'function'}
        slots = [va for va in reach.values() if world.image.section(va) == '.got' and closure.destination(world, va)[1] == 'function']
        if all(p['passes'] for p in clean['points'].values()) and tables and len(called) > 1 and slots and any(
                world.image.section(va) == '.data.rel.ro' for va in reach.values()):
            break
    else:
        raise SystemExit('no clean control function')
    print('control function %#x, %d bytes' % (start, end - start))
    row, = world.code[start]

    def field(want):
        for off, (form, after, _) in sorted(operands.items()):
            if form in ('rip', 'branch'):
                va = start + after + struct.unpack_from('<i', body, off)[0]
                to, kind = closure.destination(world, va)
                if not start <= va < end and want(world.image.section(va), kind):
                    return off, va, to
        raise SystemExit('no such operand')

    def expect(name, point, reason=''):
        got = closure.measure(world, support)[2]['points'][str(point)]
        if got['passes'] or reason not in ' '.join(got['open']):
            raise SystemExit('control accepted: ' + name)
        print('refused at point %d: %s (%s)' % (point, name, ', '.join(got['open'])))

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
    world.setting = lambda w, source: closure.EDITED + ': control'
    expect('a body from an edited library source', 2, 'edited library source')
    del world.setting
    world.releases[start] = {'start': '%#x' % start, 'release': '1.0.154', 'result': 'contradicted'}
    expect('a body from a serde_json release that #115 contradicts', 2, 'contradicts')
    del world.releases[start]
    seen = closure.location
    world_location = lambda w, va: '/x' + closure.SERDE + 'read.rs:570:9' if w.image.section(va) == '.data.rel.ro' else seen(w, va)
    if any(world.image.section(va) == '.data.rel.ro' for va in reach.values()):
        closure.location = world_location
        expect('a Location in serde_json without a recorded release', 2, 'not recorded')
        closure.location = seen
    else:
        raise SystemExit('the control function reaches no .data.rel.ro')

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

    # a constant that only a pointer in the data reaches
    slots = [(at, to) for w in {id(w): w for w in map(world.cover, (va for va in reach.values() if world.image.section(va) == '.data.rel.ro')) if w}.values()
             for at in range((w['address'] + 7) & ~7, w['address'] + w['size'] - 7, 8) if (to := world.image.relative(at)) is not None
             and world.image.section(to) == '.rodata' and to not in reach.values()]
    world.data = [w for w in world.data if not w['address'] <= slots[0][1] < w['address'] + w['size']]
    world.data_at = [w['address'] for w in world.data]
    expect('the data window behind a pointer removed', 5, 'reached through a pointer')
    world.data, world.data_at = all_data

    for step in (4, -4):
        patched(tables[0], struct.pack('<i', struct.unpack_from('<i', body, tables[0])[0] + step))
        expect('a jump table moved by %+d bytes' % step, 5, 'jump table')
        restore()

    # 6: unwind
    verdict = world.equal[start]
    world.equal[start] = dict(verdict, record='0' * 16)
    expect('an unwind verdict for another record', 6)
    del world.equal[start]
    expect('no unwind verdict', 6)
    # another function, because this one may have no personality routine
    other = next(row for row in start_list if row[0] in world.equal and world.frames.frame(row[0])['personality'] and len(world.code.get(row[0], ())) == 1
                 and world.equal[row[0]]['evidence'].split('/')[2] not in closure.PARTLY)
    world.counted, kept = [other], world.equal[other[0]]
    if not closure.measure(world, support)[2]['points']['6']['passes']:
        raise SystemExit('no clean control function with a personality routine')
    world.equal[other[0]] = dict(kept, evidence='research/work-items/%s/records.json' % closure.PARTLY[0])
    expect('a verdict that leaves out the personality routine', 6, 'personality')
    world.equal[other[0]], world.counted = kept, [(start, end, why)]
    world.equal[start] = verdict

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
