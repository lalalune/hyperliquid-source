"""Static comparison of the #115 writer drain, including its error branch."""
import argparse
import importlib.util
import json
from pathlib import Path
import runpy
import struct

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
base = runpy.run_path(str(HERE.parent / 'RE-012-i3911-delay-table/check.py'))
Image, bp, elf, dest, cfi, SHA = (base[k] for k in ('Image', 'bp', 'elf', 'dest', 'cfi', 'SHA'))
require = bp.require
START = 0x47718a0
END = 0x4771db9

# Displacement offset, raw native destination, optional GOT referent, linked name.
FREE = (0x64df4a0, 0x635de30, '_rjem_sdallocx')
NOW = (0x64e0990, 0x1629690, '8location3now')
NEXT = (0x4766510, None, 'dying_next')
EDGES = {
    37: NOW, 49: (0x64e0008, 0x154ce40, '8location4tick'),
    94: (0x64965b8, None, 'empty tail'), 108: (0x64965a8, None, 'empty head'),
    241: (0x476be20, None, '11report_rows5build'), 252: NOW,
    338: (0x64e0f80, 0x1546570, '8location6rotate'), 390: FREE,
    473: (0x64e0020, 0x14c3b30, '8location4open'),
    481: (0x4770570, None, 'drop_in_place$LT$location..Writer'),
    596: (0x47744e0, None, '11report_rows5write'),
    634: (0x64e0f88, 0x64ffe50, '8location7ENABLED'),
    654: (0x14c3950, None, '11report_rows6writer'),
    662: (0x1533e80, None, '9flush_buf'),
    682: (0x14c4d00, None, 'drop_in_place$LT$std..io..error..Error'),
    889: FREE, 961: FREE, 1000: NEXT, 1027: FREE, 1047: NEXT, 1147: FREE,
    1269: (0x47700a0, None, 'drop_in_place$LT$report_rows..Table'),
    1287: (0x4770350, None, 'drop_in_place$LT$report_rows..Event'),
    1295: (0x63f0a50, None, '_Unwind_Resume'),
    1301: (0x64df4c0, 0x1680cab, 'panic_in_cleanup')
}


def empty_map(im, addr):
    ptr = im.slots[addr]
    require(im.read(addr, 32) == bytes(32) and
            not any(addr + k in im.slots for k in (8, 16, 24)), 'empty map words')
    require(ptr % 16 == 0 and im.read(ptr, 16) == b'\xff' * 16, 'control group')
    return dict(address=addr, control=ptr, bytes=im.read(ptr, 16).hex())


def compare(node, build):
    require(bp.digest(node.data) == SHA and node.fdes[START]['end'] == END, 'target')
    call = node.read(0x4fcaf96, 10)
    require(call[:6].hex() == '498d7f30ff15' and dest(call, 0x4fcaf96, 6) == 0x64e70a0
            and node.slots[0x64e70a0] == START, 'writer caller')
    symbols = elf['symtab'](build.data, build.secs)
    funcs = {a: (s, n) for s, k, _, a, n in symbols if k == 2 and n}
    va, = [a for a, (s, _) in funcs.items() if '11report_rows5drain17h' in s]
    rel = list(struct.iter_unpack('<QQq', build.section('.rela.text')))

    def body(addr):
        name, n = funcs[addr]
        fields = [dict(offset=o-addr, kind=i & 0xffffffff, addend=add)
                  for o, i, add in rel if addr <= o < addr+n]
        return name, build.read(addr, n), fields

    name, code, fields = body(va)
    native = node.read(START, END-START)
    require(len(code) == len(native) and build.fdes[va]['end'] == va+len(code), 'extent')
    require([f['offset'] for f in fields] == list(EDGES), 'relocation inventory')
    links, helpers, mapping = [], [], {}
    for f in fields:
        off = f['offset']
        t, referent, role = EDGES[off]
        kind = 2 if off in (94, 108) else 9 if referent else 4
        require(kind == f['kind'] and dest(native, START, off) == t, 'field')
        s = dest(code, va, off)
        prefix = {94: b'\x0f\x10\x05', 108: b'\x0f\x10\x05', 634: b'\x48\x8b\x05',
                  889: b'\x4c\x8b\x3d', 1027: b'\x4c\x8b\x3d', 1147: b'\x4c\x8b\x25'}.get(
            off, b'\xff\x15' if kind == 9 else b'\xe8')
        require(code[off-len(prefix):off] == prefix, 'operand encoding')
        if f['addend'] != -4:
            section = '.data.rel.ro' if kind == 2 else '.text'
            require(kind != 9 and build.secs[section]['addr']+f['addend']+4 == s, 'addend')
        entry = dict(offset=off, source=s, target=t, role=role)
        links.append(entry)
        if kind == 2:
            if off == 108:
                require(dest(code, va, 94) == s+16 and node.slots[t] == 0x450150, 'reset')
                entry.update(target_data=empty_map(node, t), source_data=empty_map(build, s))
            continue
        if referent:
            require(node.slots[t] == referent, 'GOT destination')
            t, s = referent, build.slots[s]
            entry.update(target_function_or_data=t, source_function_or_data=s)
        if off == 634:
            require(any(role in sym and a == s and n == 1 for sym, _, _, a, n in symbols),
                    'flush flag')
            for image, addr in [(node, t), (build, s)]:
                bss = image.secs['.bss']
                require(bss['addr'] <= addr < bss['addr']+bss['size'], 'flag storage')
        elif role == '_Unwind_Resume':
            entry.update(target_import=node.unwind(t), source_import=build.unwind(s))
        else:
            symbol, b, masks = body(s)
            require(role in symbol, 'helper symbol '+symbol)
            if t in mapping:
                require(mapping[t] == s, 'inconsistent repeated call')
                continue
            require(s not in mapping.values(), 'collapsed helpers')
            mapping[t] = s
            n = node.read(t, node.fdes[t]['end']-t)
            helper = dict(target=t, source=s, symbol=symbol, source_hex=b.hex(),
                          target_sha256=bp.digest(n), source_sha256=bp.digest(b),
                          target_length=len(n), source_length=len(b), relocations=masks)
            if len(n) == len(b):
                helper['comparison'] = bp.compare(b, n, masks)
            if off == 241:
                # Validate the table in this same ELF, including both resume calls.
                require(t == base['START'] and len(masks) == len(base['EDGES']) and
                        helper['comparison']['relocation_qualified'], 'table in drain build')
                helper['bindings'] = []
                for mask, (pos, expected, label) in zip(masks, base['EDGES']):
                    got = label == 'driftsort_main'
                    addr = dest(b, s, pos)
                    add = mask['addend']
                    require(mask['offset'] == pos and mask['kind'] == (9 if got else 4)
                            and dest(n, t, pos) == expected, 'table edge')
                    if pos in (299, 320):
                        require(build.secs['.text']['addr'] + add + 4 == addr, 'table cleanup')
                    else:
                        require(add == -4, 'table addend')
                    link = dict(offset=pos, target=expected, source=addr, role=label)
                    if got:
                        require(node.slots[expected] == 0x476cbd0, 'table sort')
                        link.update(target_function=node.slots[expected],
                                    source_function=build.slots[addr])
                        addr = build.slots[addr]
                    if label == '_Unwind_Resume':
                        link.update(target_import=node.unwind(expected), source_import=build.unwind(addr))
                    else:
                        require(label in funcs[addr][0], 'table helper')
                        link['symbol'] = funcs[addr][0]
                    helper['bindings'].append(link)
                helper['target_cfi'], helper['source_cfi'] = cfi(node, t), cfi(build, s)
                require(helper['target_cfi'] == helper['source_cfi'], 'table CFI and LSDA sites')
            helpers.append(helper)

    def accepts(buf):
        return (all(dest(buf, START, o) == edge[0] for o, edge in EDGES.items())
                and bp.compare(code, buf, fields)['relocation_qualified'])

    require(accepts(native), 'body')
    for i, byte in enumerate(native):
        require(not accepts(native[:i]+bytes([byte ^ 1])+native[i+1:]), 'accepted flip')
    t, s = cfi(node, START), cfi(build, va)
    require(t == s and len(t['sites']) == 8, 'unwind')
    # LPStart omitted, indirect PC-relative type table base at +3+53.
    # The action is a negative filter with an empty specification.
    def exception_data(image, addr):
        fde = image.fdes[addr]
        lsda = image.read(fde['lsda'], 56)
        require(lsda[:5].hex() == 'ff9b35012f' and lsda[52:].hex() == '7f000000',
                'LSDA bounds and action')
        field = fde['cie'] + 19
        slot = field + struct.unpack('<i', image.read(field, 4))[0]
        return dict(fde=fde, lsda_hex=lsda.hex(), slot=slot, personality=image.slots[slot])

    tn, sb = exception_data(node, START), exception_data(build, va)
    require(tn['lsda_hex'] == sb['lsda_hex'] and tn['slot'] == 0x64efa28
            and tn['personality'] == 0x5cad7b0, 'LSDA or personality')
    sym, b, masks = body(sb['personality'])
    require(sym == 'rust_eh_personality' and node.fdes[tn['personality']]['end']
            == tn['personality']+len(b), 'personality extent')
    unwind = dict(target=tn, source=sb, source_hex=b.hex(), relocations=masks,
                  comparison=bp.compare(b, node.read(tn['personality'], len(b)), masks))
    row = dict(start=START, end=END, component='transport', function='drain',
               source_offset=0, source_va=va, symbol=name, source_body_sha256=bp.digest(code),
               target_body_sha256=bp.digest(native), target_hex=native.hex(),
               comparison=bp.compare(code, native, fields), relocations=fields, bindings=links,
               source_cfi=s, target_cfi=t, unwind=unwind, rejected_flips=len(native))
    return dict(target_sha256=SHA, records=[row], caller=dict(call=0x4fcaf9a,
                code=call.hex(), slot=0x64e70a0), helpers=helpers), code


def register(report):
    spec = importlib.util.spec_from_file_location('forwarders',
        HERE.parent / 'RE-012-node115-channel-forwarder-workers/rebuild.py')
    reg = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(reg)
    reg.PACKET = reg.LINK.PACKET = HERE
    reg.LINK.REL = HERE.relative_to(ROOT).as_posix()
    reg.LINK.ID = 'writer-drain'
    reg.LINK.FUNCTIONS = {'drain': (START, 'Drain writer delays and conditionally flush the report')}
    reg.SHARD = ROOT / 'research/byte-windows/fp-transport.json'
    pretty = reg.SHARD.read_text(encoding="utf-8").startswith('{\n  "schema_version"')
    index = ROOT / 'research/byte-windows.json'
    indent_index = index.read_text(encoding="utf-8").startswith('{\n  "schema_version"')
    reg.register(report)
    if indent_index:
        index.write_text(json.dumps(json.loads(index.read_text(encoding="utf-8")), indent=2) + '\n', encoding="utf-8")
    if pretty:
        reg.SHARD.write_text(json.dumps(json.loads(reg.SHARD.read_text(encoding="utf-8")), indent=2) + '\n', encoding="utf-8")


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--register', action='store_true')
    args = parser.parse_args()
    node = Image(ROOT / 'artifacts/node/115/hl-node')
    print('RE-012 node115', SHA)
    for d in ('drain-a', 'drain-b'):
        report, code = compare(node, Image(ROOT / 'work' / d / 'release/report-rows'))
        for name, raw in [('records.json', (json.dumps(report, indent=2, sort_keys=True)+'\n').encode()),
                          ('rebuilt.bin', code)]:
            if args.write and d == 'drain-a':
                (HERE / name).write_bytes(raw)
            require((HERE / name).read_bytes() == raw, name+' differs')
        row = report['records'][0]
        print(d, hex(START), len(code), 'raw', row['comparison']['raw_equal_bytes'],
              '25 bindings, 1305 flips rejected, CFI and 8 LSDA rows equal')
        table, = [h for h in report['helpers'] if h['target'] == base['START']]
        print(d, 'same link', hex(table['target']), table['source_length'], 'raw',
              table['comparison']['raw_equal_bytes'], '10 bindings, CFI and LSDA rows equal')
    if args.register:
        register(report)
