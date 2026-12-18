"""Bind the #115 writer sequence to its caller, payload and two traversal paths."""
import json
from pathlib import Path
import runpy
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = Path.cwd()
BASE = runpy.run_path(str(ROOT/'research/work-items/RE-012-i3911-delay-table/check.py'))
Image, bp, elf, dest, cfi, SHA = (BASE[k] for k in ('Image', 'bp', 'elf', 'dest', 'cfi', 'SHA'))
require = bp.require
FRAME, SEQ, STATS, ESC, GROW = 0x47744e0, 0x4776230, 0x4771750, 0x4778320, 0x4787e90
PATH = b'/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/alloc/src/collections/btree/navigate.rs'
LOC = {0x64963e0: (534, 47), 0x64963b0: (161, 36)}
PANIC = 0x64df830
EDGES = {975: ESC, 1063: STATS, 1766: ESC,
         **dict.fromkeys((1873, 1923, 1982, 2036, 2078, 2111, 2615, 2660,
                          2705, 2745, 2778, 2816, 2852, 2901), GROW),
         2927: 0x64963e0, 2933: PANIC, 2942: 0x64963e0, 2948: PANIC,
         2957: 0x64963e0, 2963: PANIC, 2972: 0x64963b0, 2978: PANIC}


def location(im, addr, position):
    data = im.read(addr, 24)
    ptr = im.slots[addr]
    require(data == struct.pack('<QQII', 0, len(PATH), *position)
            and im.read(ptr, len(PATH)) == PATH, 'B-tree location')
    return dict(address=addr, path=PATH.decode(), position=position, pointer=ptr)


def compare(node, build, control=False, drain_frame=None, drain_offset=375, split=False):
    funcs = {a: (s, n) for s, k, _, a, n in elf['symtab'](build.data, build.secs) if k == 2 and n}
    rel = list(struct.iter_unpack('<QQq', build.section('.rela.text')))

    def body(a):
        symbol, n = funcs[a]
        return build.read(a, n), [dict(offset=o-a, kind=i & 0xffffffff, addend=d)
                                  for o, i, d in rel if a <= o < a+n]

    def helper(t, s, name):
        require(name in funcs[s][0], name)
        source, fields = body(s)
        native = node.read(t, node.fdes[t]['end']-t)
        result = dict(target=t, source=s, symbol=funcs[s][0], source_hex=source.hex(),
                      target_sha256=bp.digest(native), target_size=len(native),
                      source_size=len(source), fields=fields)
        if len(native) == len(source):
            result.update(comparison=bp.compare(source, native, fields),
                          cfi_equal=cfi(node, t) == cfi(build, s))
        return result

    require(bp.digest(node.data) == SHA and node.fdes[SEQ]['end'] == 0x4776ddc, 'target')
    for pc, end in [(0x4771af3, FRAME), (0x4774634, SEQ)]:
        call = node.read(pc, 5)
        require(call[0] == 232 and dest(call, pc, 1) == end, 'native call')
    if drain_frame is None:
        # DelayReport is the first function pointer in the typed roots tuple.
        root, = [a for a, (name, _) in funcs.items() if '4logs5roots17h' in name]
        raw, fields = body(root)
        wrapper = dest(raw, root, 20)
        require(raw[17:20] == bytes.fromhex('488d05') and
                dict(offset=20, kind=2, addend=wrapper-build.secs['.text']['addr']-4) in fields
                and '4logs5write' in funcs[wrapper][0], 'typed root')
        jump, jfields = body(wrapper)
        require(len(jump) == 5 and jump[0] == 0xe9 and
                jfields == [dict(offset=1, kind=4, addend=-4)], 'typed wrapper')
        frame = dest(jump, wrapper, 1)
        off, role, payload_role = 382, '11write_frame', 'WriterDelay'
    else:
        frame, off = drain_frame, drain_offset
        role = '11report_rows6output5write17h' if split else '11report_rows5write17h'
        payload_role = 'report_rows..Delay'
    caller = helper(FRAME, frame, role)
    raw_frame, ffields = body(frame)
    require(raw_frame[off-1] == 0xe8 and dict(offset=off, kind=4, addend=-4) in ffields,
            'collector call')
    va = dest(raw_frame, frame, off)
    caller.update(call_offset=off)
    if drain_frame is None:
        caller.update(root=root, root_hex=raw.hex(), wrapper=wrapper, jump_hex=jump.hex())
    code, fields = body(va)
    if control:
        require('11collect_map' in funcs[va][0] and len(code) != 2988, 'map control')
        return dict(caller=caller, map=helper(SEQ, va, '11collect_map'))
    require('11collect_seq' in funcs[va][0] and len(code) == 2988
            and build.fdes[va]['end'] == va+2988, 'collector symbol and FDE')
    native = node.read(SEQ, 2988)
    require(fields == [dict(offset=o, kind=2 if t in LOC else 9 if t == PANIC else 4,
                            addend=-4) for o, t in EDGES.items()], 'relocations')
    links, bindings, helpers = {}, [], {}
    for o, t in EDGES.items():
        s = dest(code, va, o)
        require(links.setdefault(t, s) == s and dest(native, SEQ, o) == t, 'call or data edge')
        edge = dict(offset=o, target=t, source=s)
        if t in LOC:
            edge.update(native=location(node, t, LOC[t]), linked=location(build, s, LOC[t]))
        elif t == PANIC:
            require(node.slots[t] == 0x1680c10, 'unwrap GOT')
            helpers[t] = helper(node.slots[t], build.slots[s], 'unwrap_failed')
        else:
            helpers[t] = helper(t, s, {ESC: 'format_escaped_str_contents', STATS: payload_role,
                                        GROW: 'do_reserve_and_handle'}[t])
        bindings.append(edge)
    require(len(set(links.values())) == len(links), 'alias')
    for h in helpers.values():
        require(h['comparison']['relocation_qualified'] and h['cfi_equal'], 'callee')
    # Resolve the payload keys and both field-writer calls, including repeated max/total.
    payload, _ = body(links[STATS])
    keys = []
    for p, addr, label in [(58, 0x7e1447, b'n'), (103, 0x7e1448, b'total'), (141, 0x7e144d, b'max')]:
        source = dest(payload, links[STATS], p)
        require(dest(node.read(STATS, 326), STATS, p) == addr
                and node.read(addr, len(label)) == build.read(source, len(label)) == label, 'key')
        keys.append(dict(offset=p, target=addr, source=source, key=label.decode()))
    writers = {}
    for p, addr in [(76, 0x4777ad0), (118, 0x47781a0), (159, 0x47781a0)]:
        source = dest(payload, links[STATS], p)
        require(dest(node.read(STATS, 326), STATS, p) == addr
                and writers.setdefault(addr, source) == source, 'entry')
        helpers[addr] = helper(addr, source, 'serialize_entry')
    require(len(set(writers.values())) == 2, 'distinct numeric types')
    tables = []
    for p, addr, n in [(20, 0x64e13d8, 256), (27, 0x64e13e0, 16), (136, 0x64df508, 0)]:
        linked = dest(body(links[ESC])[0], links[ESC], p)
        require(dest(node.read(ESC, 552), ESC, p) == addr, 'escape GOT')
        x, y = node.slots[addr], build.slots[linked]
        if n:
            require(node.read(x, n) == build.read(y, n), 'escape table')
        else:
            require(x == y == 'memcpy', 'copy')
        tables.append(dict(target=x, source=y, length=n, data=node.read(x, n).hex() if n else None))

    def accepts(buf):
        return (len(buf) == len(code) and all(dest(buf, SEQ, o) == t for o, t in EDGES.items())
                and bp.compare(code, buf, fields)['relocation_qualified'])

    require(accepts(native) and not accepts(native[:-1]) and not accepts(native+b'\0'), 'bounds')
    for i, byte in enumerate(native):
        require(not accepts(native[:i]+bytes([byte ^ 1])+native[i+1:]), 'accepted mutation')
    unwind = cfi(node, SEQ)
    lsda = node.read(node.fdes[SEQ]['lsda'], 32)
    require(unwind == cfi(build, va) and len(unwind['sites']) == 5
            and lsda[:4] == bytes.fromhex('ffff011c')
            and lsda == build.read(build.fdes[va]['lsda'], 32), 'unwind')
    return dict(target_sha256=SHA, caller=caller, start=SEQ, end=SEQ+len(code),
                source_va=va, symbol=funcs[va][0], target_hex=native.hex(), source_hex=code.hex(),
                target_body_sha256=bp.digest(native), source_body_sha256=bp.digest(code),
                comparison=bp.compare(code, native, fields), relocations=fields,
                bindings=bindings, keys=keys, tables=tables, helpers=list(helpers.values()),
                cfi=unwind, lsda=lsda.hex(), rejected_flips=len(native))


if __name__ == '__main__':
    node = Image(ROOT/'artifacts/node/115/hl-node')
    work = ROOT/'work/sequence-3911'
    print('RE-012 #3911 Linux x86-64 node #115', SHA)
    for label in ('a', 'b', 'map'):
        result = compare(node, Image(work/label/'line'), label == 'map')
        if label == 'map':
            print('map control', result['map']['source_size'], 'versus 2988')
            a, b = report['caller'], result['caller']
            require(a['source_size'] == b['source_size'] == 773 and
                    [(f['offset'], f['kind']) for f in a['fields']] ==
                    [(f['offset'], f['kind']) for f in b['fields']], 'frame field layout')
            diff = bp.compare(bytes.fromhex(a['source_hex']), bytes.fromhex(b['source_hex']),
                              a['fields'])
            require(diff['relocation_qualified'], 'map frame changed outside link fields')
            print('sequence vs map frame', diff['raw_equal_bytes'], 'raw,',
                  diff['non_relocation_bytes'], 'equal outside fields')
            report['control'] = result
            report['frame_control_comparison'] = diff
            continue
        if label == 'a':
            report = result
        require(report == result, 'build mismatch')
        print(label, hex(SEQ), result['comparison']['raw_equal_bytes'],
              'raw, 2888/2888 outside 25 fields, 5 LSDA rows, 2988 flips and both bounds rejected')
    for h in [report['caller'], *report['helpers']]:
        print(hex(h['target']), h['source_size'], 'vs', h['target_size'],
              h.get('comparison', {}).get('relocation_qualified', 'unequal extent'))
    output = (json.dumps(report, indent=2, sort_keys=True)+'\n').encode()
    path = HERE/'records.json'
    if sys.argv[1:] == ['--write']:
        path.write_bytes(output)
    require(path.read_bytes() == output, 'records differ')
