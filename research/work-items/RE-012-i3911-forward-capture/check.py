"""Validate the #115 forwarding capture and the three directly called releases."""
import argparse
from collections import Counter
import io
import json
from pathlib import Path
import runpy
import struct

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
base = runpy.run_path(str(HERE.parent / 'RE-012-i3911-owned-lock/check.py'))
v, unwind, sha = base['v'], base['unwind'], base['sha']
require = v.require
forward, receiver, links, pair = 0x5a5ba50, 0x5a3b0b0, 0x5a3aaf0, 0x5a56e20
names = {forward: 'probe..Forward$', receiver: 'UnboundedReceiver$LT$messages..Task',
         links: 'links_up..Links$', pair: 'probe..Pair$'}
meter, task_arc, numbered_arc = 0x64e6eb0, 0x64e6f00, 0x64e71f0
resume, panic, pop = 0x63f0a50, 0x64df4c0, 0x5818e00
got = {meter: 0x5a8c0f0, task_arc: 0x5a8d900, numbered_arc: 0x5a8bb00,
       0x64e01e8: 0x5ce57c0, 0x64e01f8: 0x5bb59d0, 0x64e02e8: 0x5c9b050,
       panic: 0x1680cab}
markers = {**names, **dict.fromkeys((meter, task_arc, numbered_arc), '9drop_slow'),
           0x64e01e8: 'notify_waiters', 0x64e01f8: 'lock_slow', 0x64e02e8: 'process5abort',
           resume: '_Unwind_Resume', panic: 'panic_in_cleanup', pop: '3pop17h',
           0x5a4c620: 'drop_in_place$LT$messages..Task', 0x5a47090: 'mpsc..chan..Rx',
           0x581c180: '5close17h', 0x581c500: '5close17h', 0x5a3a1e0: 'links_up..Counted'}
edges = {
    forward: [receiver, meter, links, pair, meter, links, pair, resume, panic],
    pair: [0x581c500, task_arc, meter, task_arc, meter, resume, panic],
    links: [0x581c180, numbered_arc, meter, 0x5a3a1e0, numbered_arc, meter,
            0x5a3a1e0, resume, panic, panic],
    receiver: [0x64e01e8, pop, 0x5a4c620, pop, 0x5a4c620, task_arc, 0x64e02e8,
               0x64e01f8, 0x5a47090, task_arc, resume, panic, panic],
}


def extract(directory):
    result = {}
    for path in directory.glob('probe.probe.*.rcgu.o'):
        obj = v.Object(path)
        elf = ELFFile(io.BytesIO(path.read_bytes()))
        for name, sec, off, size, kind in obj.symbols:
            if not sec or kind != 2 or 'drop_in_place$LT$' not in name:
                continue
            for start, marker in names.items():
                if 'drop_in_place$LT$' + ('tokio..sync..mpsc..unbounded..' if start == receiver else '') + marker not in name:
                    continue
                require(start not in result and off == 0 and size == len(obj.data[sec]), 'function')
                sym, = elf.get_section_by_name('.symtab').get_symbol_by_name(name)
                refs = [dict(offset=x, kind=k, addend=a, symbol=s[0]) for x,k,a,s in obj.rela(sec)]
                result[start] = dict(symbol=name, body=obj.data[sec].hex(), size=size, relocations=refs,
                                     unwind=unwind['object_unwind'](elf, sym))
    return result


def bind(start, code, native, refs, frames, aliases):
    score = v.bp.compare(code, native, refs)
    require(score['relocation_qualified'], 'unexpected bytes')
    ins = base['proof']['decode'](native, start)
    for r, dest in zip(refs, edges[start], strict=True):
        off, sym = r['offset'], r['symbol']
        require(r['kind'] == (9 if dest in got else 4) and r['addend'] == -4 and
                markers[dest] in sym and code[off:off+4] == bytes(4), 'source operand')
        require(aliases.setdefault(dest, sym) == sym, 'inconsistent compiler symbol')
        site, = [i for i in ins if i.address+i.size == start+off+4]
        require(site.mnemonic in ('call', 'jmp') and site.size == (6 if dest in got else 5),
                'call boundary')
        require(start+off+4+struct.unpack_from('<i', native, off)[0] == dest, 'wrong endpoint')
        require(got.get(dest, dest) in frames or dest == resume, 'destination FDE')
        r.update(destination=dest, instruction=site.address, operation=site.mnemonic)
    return score


def pads(row):
    # These two small call-site tables use one-byte ULEBs throughout.
    table = bytes.fromhex(row['unwind']['lsda_hex'])
    require(table[:2] == b'\xff\x9b' and table[3] == 1, 'LSDA encoding')
    entries = table[5:5+table[4]]
    require(len(entries) == table[4] and max(entries) < 128, 'single byte entries')
    return [list(row) for row in struct.iter_unpack('BBBB', entries)]


def diagnostics(folder):
    counts = Counter()
    for line in (folder/'diagnostics.log').read_text(encoding="utf-8").splitlines():
        prefix = 'Error importing module: Failed to import function '
        require(line.startswith(prefix) and line.endswith(' due to None'), 'unexpected diagnostic')
        counts[line[len(prefix):-len(' due to None')]] += 1
    return dict(counts)


def compare(args):
    im = v.load_image()
    require(sha(im.blob) == v.TARGET_SHA256, 'digest')
    elf = ELFFile(io.BytesIO(im.blob))
    frames = {r['start']: r for r in base['eh_frame_records'](im.blob, base['sections'](im.blob))[1]}
    rel = im.relative()
    unwind['check_unwind_slots'](elf, im.blob, rel)
    require(all(rel[slot] == want for slot, want in got.items()), 'GOT')
    table = 0x64b8df8
    route = 0x5a35480
    require(rel[table] == forward and rel[table+24] == route and
            struct.unpack('<QQ', v.read(im, table+8, 16)) == (152, 8), 'closure layout')
    incoming = {}
    for start in [route, 0x5a79040]:
        ins = base['proof']['decode'](v.read(im, start, frames[start]['end']-start), start)
        incoming[hex(start)] = base['proof']['direct'](ins, forward)
    require(list(incoming.values()) == [[0x5a35dbe, 0x5a35f1c], [0x5a79306]], 'callers')
    combined, separate = [extract(args.work/'first'/mode) for mode in ('forward','receiver')]
    for mode, old in [('forward', combined), ('receiver', separate)]:
        require(old == extract(args.work/'second'/mode), 'repeat '+mode)
    messages = {mode: diagnostics(args.work/'first'/mode) for mode in ('forward','receiver','plain')}
    for mode in ('forward', 'receiver'):
        require(messages[mode] == diagnostics(args.work/'second'/mode), 'diagnostic counts')
    control = extract(args.work/'first/plain')
    rows, aliases = [], {}
    for start in (forward, links, pair, receiver):
        row = (separate if start == receiver else combined)[start]
        frame = frames[start]
        raw = bytes.fromhex(row['body'])
        native = v.read(im, start, frame['end']-start)
        score = bind(start, raw, native, row['relocations'], frames, aliases)
        cfi = unwind['check_unwind'](im.blob, elf, frame, row['unwind'])
        row.update(start=start, end=frame['end'], source_offset=0, source_body_sha256=sha(raw),
                   target_body_sha256=sha(native), target_hex=native.hex(), frame=frame,
                   comparison=score, unwind=cfi)
        for i in range(len(native)):
            damaged = bytearray(native)
            damaged[i] ^= 1
            try:
                bind(start, raw, damaged, row['relocations'], frames, aliases)
            except ValueError:
                continue
            raise ValueError('undetected corruption')
        print(hex(start), 'raw', score['raw_equal_bytes'], '/', len(raw), 'outside fields',
              score['equal_non_relocation_bytes'], '/', score['non_relocation_bytes'],
              'LSDA', len(cfi['lsda_hex'])//2, 'CFI equal, rejected flips', len(native))
        rows.append(row)
    require(len(set(aliases.values())) == len(aliases), 'aliased destinations')
    rows[0].update(component='transport', function='capture')
    before, after = pads(control[forward]), pads(rows[0])
    require(before[:3] == [[7,5,70,0], [26,6,60,0], [36,5,65,0]], 'control unwind')
    require(after[:2] == [[7,5,65,0], [36,5,60,0]], 'selected unwind')
    require(not any(a <= 26 < a+size for a,size,_,_ in after), 'meter cleanup')
    print('LLVM import diagnostics', {k:sum(v.values()) for k,v in messages.items()})
    print('forward control', control[forward]['size'], 'combined receiver', combined[receiver]['size'])
    return dict(target_sha256=v.TARGET_SHA256, table=table, incoming=incoming, got=got,
                records=rows[:1], helpers=rows[1:], plain=control[forward], diagnostics=messages,
                call_sites=dict(plain=before, forward=after),
                combined_receiver=combined[receiver])


def register(report):
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        'forwarders', HERE.parent / 'RE-012-node115-channel-forwarder-workers/rebuild.py')
    reg = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(reg)
    reg.PACKET = reg.LINK.PACKET = HERE
    reg.LINK.REL = HERE.relative_to(base['ROOT']).as_posix()
    reg.LINK.ID = 'transport-forward-capture'
    reg.LINK.FUNCTIONS = {'capture': (forward, 'Drop the 152-byte blocking forwarding capture')}
    reg.SHARD = base['ROOT'] / 'research/byte-windows/fp-transport.json'
    pretty = reg.SHARD.read_text(encoding="utf-8").startswith('{\n  "schema_version"')
    reg.register(report)
    if pretty:
        reg.SHARD.write_text(json.dumps(json.loads(reg.SHARD.read_text(encoding="utf-8")), indent=2)+'\n', encoding="utf-8")


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('work', type=Path)
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--register', action='store_true')
    args = parser.parse_args()
    print('node115', v.TARGET_SHA256)
    report = compare(args)
    require(report['plain']['size'] == 128 and report['combined_receiver']['size'] == 468, 'controls')
    for name, data in [('records.json', (json.dumps(report, indent=2, sort_keys=True)+'\n').encode()),
                       ('rebuilt.bin', bytes.fromhex(report['records'][0]['body']))]:
        if args.write:
            (HERE/name).write_bytes(data)
        require((HERE/name).read_bytes() == data, name)
    if args.register:
        register(report)
