"""Compare the complete pair frame from its drain edge through record output."""
import json
from pathlib import Path
import runpy
import struct
import sys

HERE = Path(__file__).resolve().parent
joined = runpy.run_path(str(HERE.parent/'joined/check.py'))
parent, seq = joined['parent'], joined['seq']
Image, bp, elf, dest, cfi, SHA = (parent[k] for k in ('Image', 'bp', 'elf', 'dest', 'cfi', 'SHA'))
require = bp.require
DRAIN, FRAME, TABLE = 0x47718a0, 0x47744e0, 0x476be20
STAMP, COLLECT, RECORD = 0x4779470, 0x4776230, 0x14c37f0
ERROR, STREAM_ERROR, RESUME = 0x4775060, 0x14c4d00, 0x63f0a50
FREE = 0x64df4a0
FRAME_EDGES = {27: 0x64df480, 82: STAMP, 341: COLLECT, 372: FREE, 407: FREE, 418: ERROR,
               434: FREE, 578: RECORD, 621: 0x4787e90, 654: 0x4787e90, 689: 0x14cac50,
               720: 0x64df498, 779: FREE, 787: RESUME}
OUTPUT = {24: 0x14c3950, 61: 0x64df508, 81: 0x64e0008, 93: 0x14c3950,
          101: 0x1533e80, 118: STREAM_ERROR, 148: 0x64e0010, 165: STREAM_ERROR}
DROP = {107: FREE, 134: FREE, 181: FREE, 197: FREE, 205: RESUME}
GOT = {FREE: 0x635de30, 0x64df480: 0x6355830, 0x64df498: 0x141e264,
       0x64df508: 'memcpy', 0x64e0008: 0x154ce40, 0x64e0010: 0x1533d60}
ROLES = {FREE: '_rjem_sdallocx', 0x64df480: '_rjem_malloc', 0x64df498: 'handle_error',
         STAMP: '9timestamp', COLLECT: '11collect_seq', RECORD: '6output12write_record',
         ERROR: 'drop_in_place$LT$std..io..error..Error',
         STREAM_ERROR: 'drop_in_place$LT$std..io..error..Error',
         0x4787e90: 'do_reserve_and_handle', 0x14cac50: 'do_reserve_and_handle',
         0x64e0008: '9FlushGate4tick', 0x64e0010: 'write_all_cold',
         0x14c3950: '11report_rows6writer', 0x1533e80: '9flush_buf'}


def replay(node, label, chrono_link=None, *, stamp_size=336):
    link = chrono_link or Image(Path('work/frame-3911')/label/'driver')
    roles = dict(ROLES)
    split = label.startswith('split-')
    if split:
        roles[RECORD] = '11report_rows12write_record'
    if chrono_link:
        roles[STAMP] = 'NaiveDateTime$GT$9serialize'

    funcs = {a: (s, n) for s, k, _, a, n in elf['symtab'](link.data, link.secs) if k == 2 and n}
    rel = list(struct.iter_unpack('<QQq', link.section('.rela.text')))
    text = link.secs['.text']['addr']

    def body(a):
        symbol, n = funcs[a]
        return dict(source=a, symbol=symbol, size=n, source_hex=link.read(a, n).hex(),
                    fields=[dict(offset=o-a, kind=i & 0xffffffff, addend=d)
                            for o, i, d in rel if a <= o < a+n])

    def call(item, off, got=False, tail=False):
        buf = bytes.fromhex(item['source_hex'])
        field, = [r for r in item['fields'] if r['offset'] == off]
        a = dest(buf, item['source'], off)
        op = bytes.fromhex("ff25") if tail else b'\xff\x15' if got else b'\xe8'
        require(buf[off-len(op):off] == op and field['kind'] == (9 if got else 4)
                and (field['addend'] == -4 or (not got and text+field['addend']+4 == a)),
                'call encoding, kind or addend')
        return a

    d, = [a for a, (name, _) in funcs.items() if '11report_rows5drain17h' in name]
    drain = body(d)
    require(bp.digest(node.data) == SHA and node.fdes[DRAIN]['end'] == DRAIN+1305
            and drain['size'] == 1305 and link.fdes[d]['end'] == d+1305, 'node and drain')
    require([f['offset'] for f in drain['fields']] == list(parent['EDGES']), 'drain fields')
    drain['comparison'] = bp.compare(link.read(d, 1305), node.read(DRAIN, 1305), drain['fields'])
    require(drain['comparison']['relocation_qualified'] and cfi(node, DRAIN) == cfi(link, d),
            'drain bytes and CFI')
    for offset, target in [(241, TABLE), (596, FRAME), (682, STREAM_ERROR)]:
        require(dest(node.read(DRAIN, 1305), DRAIN, offset) == target, 'drain edge')
    frame = call(drain, 596)
    table = body(call(drain, 241))
    require('11report_rows5build' in table['symbol'] and node.fdes[TABLE]['end'] == TABLE+332,
            'table origin')
    offset = {'pic': 342, 'plain': 355}.get(label, 341)
    traversal = seq['compare'](node, link, drain_frame=frame, drain_offset=offset, split=split)
    caller = traversal['caller']
    if chrono_link:
        require(table['size'] == 332, 'PIC table')
    elif label == 'pic':
        parent['compare'](node, link)
        ts = link.slots[call(body(frame), 83, True)]
        require(caller['source_size'] == 792 and ROLES[STAMP] in funcs[ts][0]
                and table['size'] == 332, 'PIC control')
    else:
        sort = call(table, 280)
        require(table['size'] == 331 and 'driftsort_main' in funcs[sort][0]
                and node.read(TABLE+279, 2) == b'\xff\x15'
                and dest(node.read(TABLE, 332), TABLE, 281) == 0x64eb170
                and node.slots[0x64eb170] == 0x476cbd0, 'PIE sort edge')
        table.update(sort=sort, sort_symbol=funcs[sort][0], target_hex=node.read(TABLE, 332).hex())
    if label in ('pic', 'plain'):
        if label == 'plain':
            require(caller['source_size'] == 805, 'iterator control')
        return dict(table=table, frame=caller, collector=traversal['comparison'])

    links = {}
    def compare(target, a, n, edges, lsda_len):
        row = body(a)
        native, code = node.read(target, n), bytes.fromhex(row['source_hex'])
        require(node.fdes[target]['end'] == target+n and link.fdes[a]['end'] == a+n
                and len(code) == n, 'symbol or FDE')
        require([f['offset'] for f in row['fields']] == list(edges), 'field inventory')
        bindings = []
        for o, t in edges.items():
            s = call(row, o, t in GOT, edges is DROP and o == 134)
            require(dest(native, target, o) == t and links.setdefault(t, s) == s, 'destination')
            entry = dict(offset=o, source=s, target=t)
            if t in GOT:
                require(node.slots[t] == GOT[t], 'native slot')
                s = link.slots[s]
                entry.update(native_slot_value=GOT[t], source_slot_value=s)
            if t == RESUME:
                entry.update(target_import=node.unwind(t), source_import=link.unwind(s))
            elif t == 0x64df508:
                require(s == 'memcpy', 'copy slot')
            else:
                name, size = funcs[s]
                require(roles[t] in name, 'symbol '+name)
                entry.update(symbol=name, size=size)
            bindings.append(entry)

        def accepts(buf):
            return (len(buf) == n and all(dest(buf, target, o) == t for o, t in edges.items())
                    and bp.compare(code, buf, row['fields'])['relocation_qualified'])

        require(accepts(native) and not accepts(native[:-1]) and not accepts(native+b'\0'), 'extent')
        for i, byte in enumerate(native):
            require(not accepts(native[:i]+bytes([byte ^ 1])+native[i+1:]), 'mutation')
        unwind = cfi(node, target)
        require(unwind == cfi(link, a), 'unwind')
        x, y = node.fdes[target]['lsda'], link.fdes[a]['lsda']
        if lsda_len:
            data = node.read(x, lsda_len)
            require(data[:3] == b'\xff\xff\x01' and data[3]+4 == (39 if target == FRAME else lsda_len)
                    and data == link.read(y, lsda_len), 'LSDA')
            row.update(lsda=data.hex())
        else:
            require(x is None and y is None, 'unexpected LSDA')
        row.update(target=target, target_hex=native.hex(), bindings=bindings,
                   comparison=bp.compare(code, native, row['fields']), cfi=unwind, rejected_flips=n)
        return row

    rows = [compare(FRAME, frame, 791, FRAME_EDGES, 40),
            compare(RECORD, links[RECORD], 171, OUTPUT, 0),
            compare(ERROR, links[ERROR], 209, DROP, 14),
            compare(STREAM_ERROR, links[STREAM_ERROR], 209, DROP, 14)]
    require(links[COLLECT] == traversal['source_va'] and links[STREAM_ERROR if split else ERROR] == call(drain, 682)
            and links[STREAM_ERROR] != links[ERROR], 'drop instances and sequence')
    require(links[0x4787e90] == links[0x14cac50] and len(set(links.values())) == len(links)-1,
            'only reserve collapses')
    stamp = body(links[STAMP])
    if chrono_link:
        require(stamp['size'] == stamp_size and link.fdes[links[STAMP]]['end'] == links[STAMP]+stamp_size,
                'direct timestamp extent')
        return dict(rows=rows, sequence=traversal, stamp=stamp)
    collector = body(call(stamp, 31))
    require(stamp['size'] == 40 and node.fdes[STAMP]['end'] == STAMP+336
            and 'collect_str' in collector['symbol'] and collector['size'] == 306, 'timestamp split')
    return dict(target_sha256=SHA, drain=drain, table=table, rows=rows, sequence=traversal,
                stamp=stamp, collect_str=collector, native_stamp=node.read(STAMP, 336).hex())


if __name__ == '__main__':
    node = Image(Path('artifacts/node/115/hl-node'))
    print('RE-012 #3911 node #115 Linux x86-64', SHA)
    result = replay(node, 'a')
    require(result == replay(node, 'b'), 'two builds')
    for row in [result['drain'], *result['rows'], result['sequence']]:
        c = row['comparison']
        print(hex(row['target'] if 'target' in row else row.get('start', DRAIN)),
              c['bytes'], 'bytes', c['raw_equal_bytes'], 'raw', c['non_relocation_bytes'], 'outside fields')
    for label in ('pic', 'plain'):
        r = result[label] = replay(node, label)
        print(label, 'frame', r['frame']['source_size'], 'table', r['table']['size'])
    print('Two links equal. Frame, record and both drops reject all single-position flips and +/-1 lengths.')
    path = HERE/'records.json'
    data = (json.dumps(result, indent=2, sort_keys=True)+'\n').encode()
    if sys.argv[1:] == ['--write']:
        path.write_bytes(data)
    require(path.read_bytes() == data, 'saved evidence differs')
