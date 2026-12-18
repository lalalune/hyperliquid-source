"""Trace the full drain -> JSON frame -> sequence and stream edges in one link."""
from pathlib import Path
import json
import runpy
import struct
import sys

HERE = Path(__file__).resolve().parent
parent = runpy.run_path(str(HERE.parent/'check.py'))
seq = runpy.run_path(str(HERE.parent/'sequence/check.py'))
Image, bp, elf, dest, cfi, SHA = (parent[k] for k in ('Image', 'bp', 'elf', 'dest', 'cfi', 'SHA'))
require = bp.require
FRAME, RECORD, ERROR, COLD = 0x47744e0, 0x14c37f0, 0x4775060, 0x1533d60
# Change only expected linked names for the real implementations. Every
# native slot, referent, opcode, displacement offset and width is unchanged.
for pos, name in [(37, '3Utc3now'), (252, '3Utc3now'), (49, '9FlushGate4tick')]:
    edges = parent['EDGES']
    edges[pos] = (*edges[pos][:2], name)


ROTATE = 0x1546570
ROTATION = {
    44: (0x64e0f58, 0x1567ad0, 'calendar_hour'),
    97: (0x15ebba0, None, 'Display'),
    119: (0x64e0b68, 0x150ce90, 'liner_date..Day'),
    141: (0x64e0b70, 0x150cf50, 'liner_date..Hour'),
    153: (0x43ab07, None, b'\xc0\x08/hourly/\xc0\x01/\xc0\0'),
    172: (0x64df6e8, 0x141e3a0, 'format_inner'),
    266: (0x15ebba0, None, 'Display'),
    288: (0x64e0b68, 0x150ce90, 'liner_date..Day'),
    300: (0x43aa84, None, b'\xc0\x01/\xc0\0'),
    316: (0x64df6e8, 0x141e3a0, 'format_inner'),
}


def rotation(node, link, drain, control=False):
    helper, = [h for h in drain['helpers'] if h['target'] == ROTATE]
    va = helper['source']
    require(node.fdes[ROTATE]['end'] == ROTATE+387 and helper['source_length'] == 387
            and link.fdes[va]['end'] == va+387, 'rotation extents')
    if control:
        require(not helper['comparison']['relocation_qualified'] and
                len(helper['comparison']['non_relocation_difference_offsets']) == 51,
                'direct format control')
        return helper
    funcs = {a: (s, n) for s, k, _, a, n in elf['symtab'](link.data, link.secs) if k == 2 and n}
    native, code = node.read(ROTATE, 387), link.read(va, 387)
    fields = helper['relocations']
    bindings, mapping = [], {}
    require([r['offset'] for r in fields] == list(ROTATION), 'rotation fields')
    for field in fields:
        o = field['offset']
        addr, target, role = ROTATION[o]
        src = dest(code, va, o)
        # A local Display callback can use .text plus a section addend.
        addend = field['addend']
        if addr == 0x15ebba0 and addend != -4:
            require(link.secs['.text']['addr']+addend+4 == src, 'Display section addend')
        else:
            require(addend == -4, 'rotation addend')
        require(field['kind'] == (9 if target else 2)
                and dest(native, ROTATE, o) == addr and mapping.setdefault(addr, src) == src,
                'rotation operand')
        item = dict(offset=o, target=addr, source=src)
        if isinstance(role, bytes):
            require(node.read(addr, len(role)) == link.read(src, len(role)) == role, 'template')
            item.update(template_hex=role.hex())
        else:
            if target:
                require(node.slots[addr] == target, 'rotation GOT')
                src = link.slots[src]
            name, size = funcs[src]
            require(role in name, 'rotation callback')
            item.update(symbol=name, source_function=src, source_size=size,
                        target_function=target or addr)
        bindings.append(item)
    require(len(set(mapping.values())) == len(mapping), 'rotation aliases')

    def accepts(buf):
        return (len(buf) == 387 and all(dest(buf, ROTATE, o) == v[0] for o, v in ROTATION.items())
                and bp.compare(code, buf, fields)['relocation_qualified'])

    require(accepts(native) and not accepts(native[:-1]) and not accepts(native+b'\0'), 'rotation')
    for i, byte in enumerate(native):
        require(not accepts(native[:i]+bytes([byte ^ 1])+native[i+1:]), 'rotation mutation')
    unwind = cfi(node, ROTATE)
    require(unwind == cfi(link, va) and node.fdes[ROTATE]['lsda'] is None
            and link.fdes[va]['lsda'] is None, 'rotation unwind')
    return dict(bindings=bindings, cfi=unwind, target_hex=native.hex(), rejected_flips=387)


def replay(node, link):
    drain, _ = parent['compare'](node, link)
    row, = drain['records']
    shared = {e['target']: e['source'] for e in row['bindings']}
    frame = shared[FRAME]
    sequence = seq['compare'](node, link, drain_frame=frame)
    caller = sequence['caller']
    require(caller['source'] == frame and caller['source_size'] == 813
            and caller['target_size'] == 791, 'frame bounds')
    funcs = {a: (s, n) for s, k, _, a, n in elf['symtab'](link.data, link.secs) if k == 2 and n}
    rel = list(struct.iter_unpack('<QQq', link.section('.rela.text')))

    def body(a):
        name, size = funcs[a]
        return dict(source=a, symbol=name, source_hex=link.read(a, size).hex(),
                    fields=[dict(offset=o-a, kind=i & 0xffffffff, addend=d)
                            for o, i, d in rel if a <= o < a+size])

    def edge(native_off, source_off, target, role):
        src = bytes.fromhex(caller['source_hex'])
        native = node.read(FRAME, 791)
        va = dest(src, frame, source_off)
        field, = [f for f in caller['fields'] if f['offset'] == source_off]
        require(src[source_off-1] == native[native_off-1] == 0xe8
                and dest(native, FRAME, native_off) == target
                and field['kind'] == 4 and role in funcs[va][0], 'frame edge')
        require(field['addend'] == -4 or
                link.secs['.text']['addr']+field['addend']+4 == va, 'frame addend')
        return dict(target=target, source=va, native_offset=native_off, source_offset=source_off)

    calls = [edge(341, 375, 0x4776230, '11collect_seq'),
             edge(418, 456, ERROR, 'drop_in_place$LT$std..io..error..Error'),
             edge(578, 599, RECORD, '11report_rows12write_record')]
    require(calls[0]['source'] == sequence['source_va']
            and calls[1]['source'] == shared[0x14c4d00], 'sequence or drop alias')
    cold = {}

    def check(call, n, refs):
        t, a = call['target'], call['source']
        item = body(a)
        native = node.read(t, n)
        code = bytes.fromhex(item['source_hex'])
        require(node.fdes[t]['end'] == t+n and link.fdes[a]['end'] == a+n and len(code) == n,
                'FDE and symbol bounds')
        fields = item['fields']
        require([f['offset'] for f in fields] == list(refs), 'field offsets')
        links = []
        for f in fields:
            o = f['offset']
            x, y = dest(native, t, o), dest(code, a, o)
            got = x in (0x64df508, 0x64e0008, 0x64e0010, 0x64df4a0)
            require(x == refs[o] and f['kind'] == (9 if got else 4), 'edge type')
            require(f['addend'] == -4 or (not got and
                    link.secs['.text']['addr']+f['addend']+4 == y), 'edge addend')
            if x == 0x64df508:
                require(link.slots[y] == node.slots[x] == 'memcpy', 'copy')
            elif x == 0x64e0010:
                va = link.slots[y]
                require(node.slots[x] == COLD and 'write_all_cold' in funcs[va][0], 'cold')
                cold.update(body(va), target=COLD, end=node.fdes[COLD]['end'],
                            target_sha256=bp.digest(node.read(COLD, node.fdes[COLD]['end']-COLD)))
            else:
                require(shared[x] == y, 'different destination from drain')
            links.append(dict(offset=o, target=x, source=y))

        def accepts(buf):
            return (len(buf) == n and all(dest(buf, t, o) == v for o, v in refs.items())
                    and bp.compare(code, buf, fields)['relocation_qualified'])

        require(accepts(native) and not accepts(native[:-1]) and not accepts(native+b'\0'), 'extent')
        for i, byte in enumerate(native):
            require(not accepts(native[:i]+bytes([byte ^ 1])+native[i+1:]), 'mutation')
        unwind = cfi(node, t)
        require(unwind == cfi(link, a), 'CFI or sites')
        if t == RECORD:
            require(node.fdes[t]['lsda'] is None and link.fdes[a]['lsda'] is None, 'LSDA')
        else:
            data = node.read(node.fdes[t]['lsda'], 14)
            require(data[:4] == bytes.fromhex('ffff010a') and len(unwind['sites']) == 2
                    and data == link.read(link.fdes[a]['lsda'], 14), 'error LSDA')
            item.update(lsda=data.hex())
        item.update(target=t, target_hex=native.hex(), bindings=links, cfi=unwind,
                    comparison=bp.compare(code, native, fields), rejected_flips=n)
        return item

    record = check(calls[2], 171, {24: 0x14c3950, 61: 0x64df508, 81: 0x64e0008,
                                  93: 0x14c3950, 101: 0x1533e80, 118: 0x14c4d00,
                                  148: 0x64e0010, 165: 0x14c4d00})
    error = check(calls[1], 209, {107: 0x64df4a0, 134: 0x64df4a0, 181: 0x64df4a0,
                                  197: 0x64df4a0, 205: 0x63f0a50})
    return dict(target_sha256=SHA, drain=drain, frame_calls=calls, sequence=sequence,
                record=record, error=error, cold=cold, rotation=rotation(node, link, drain))


if __name__ == '__main__':
    print('RE-012 #3911 node #115 Linux x86-64', SHA)
    node = Image(Path('artifacts/node/115/hl-node'))
    for label in ('a', 'b'):
        result = replay(node, Image(Path('work/joined-3911')/label/'driver'))
        if label == 'a':
            report = result
        require(result == report, 'two builds differ')
        for key in ('record', 'error', 'sequence'):
            h = report[key]
            c = h['comparison']
            print(label, key, c['bytes'], 'bytes', c['raw_equal_bytes'], 'raw',
                  c['non_relocation_bytes'], 'outside fields, all flips rejected')
    control = Image(Path('work/joined-3911/direct/driver'))
    baseline, _ = parent['compare'](node, control)
    report['control'] = rotation(node, control, baseline, True)
    print('rotation 387 flips rejected, direct format control 51 unmasked differences')
    for h in report['drain']['helpers']:
        print(hex(h['target']), h['source_length'], 'vs', h['target_length'],
              h.get('comparison', {}).get('relocation_qualified', 'unequal extent'))
    data = (json.dumps(report, sort_keys=True, indent=2)+'\n').encode()
    path = HERE/'records.json'
    if sys.argv[1:] == ['--write']:
        path.write_bytes(data)
    require(path.read_bytes() == data, 'stored record')
