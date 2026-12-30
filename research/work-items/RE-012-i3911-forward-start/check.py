"""RE-012. Check the constructor, its two labels and its FnOnce table on #115."""
import argparse
import importlib.util
import io
import json
from pathlib import Path
import runpy
import struct

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
base = runpy.run_path('research/work-items/RE-012-i3911-owned-lock/check.py')
v, unwind, sha = base['v'], base['unwind'], base['sha']
require = v.require
START, END = 0x5a79040, 0x5a79378
TABLE, DROP, CALL = 0x64b8df8, 0x5a5ba50, 0x5a35480
LABELS = {0x455280: b'forwarded in msg', 0x455570: b'in_msg forwarder'}
ALLOC, ALIGNED, COPY = 0x64df480, 0x64df590, 0x64df508
FAIL, PANIC, LAUNCH = 0x64df490, 0x64df4c0, 0x64e1750
RESUME, INPUT = 0x63f0a50, 0x5a56dc0
GOT = {ALLOC: 0x6355830, ALIGNED: 0x63577f0, FAIL: 0x141e251,
       PANIC: 0x1680cab, LAUNCH: 0x15d63c0}
ROLES = {
    ALLOC: '_rjem_malloc', ALIGNED: '_rjem_mallocx', COPY: 'memcpy',
    LAUNCH: '6launch6launch', FAIL: 'handle_alloc_error', PANIC: 'panic_in_cleanup',
    DROP: 'probe..start..', INPUT: 'probe..Input$', RESUME: '_Unwind_Resume',
    0x5a3b0b0: 'UnboundedReceiver$LT$messages..Task',
    0x5a3a4a0: 'UnboundedSender$LT$messages..Task',
    0x5a442b0: 'ArcInner$LT$tokio..sync..mpsc..chan..Chan$LT$messages..Task',
    0x5a3aaf0: 'links_up..Links$',
}
ORDER = [ALLOC, ALIGNED, COPY, ALLOC, 0x455280, ALLOC, COPY, 0x455570, TABLE,
         LAUNCH, FAIL, FAIL, FAIL, FAIL, DROP, INPUT, PANIC, 0x5a3b0b0,
         0x5a3a4a0, PANIC, 0x5a442b0, PANIC, 0x5a3aaf0, INPUT, RESUME, PANIC]


def extract(folder):
    path, = [p for p in folder.glob('probe.probe.*.rcgu.o')
             if any('5probe5start17h' in n and sec and k == 2
                    for n, sec, _, _, k in v.Object(p).symbols)]
    o = v.Object(path)
    elf = ELFFile(io.BytesIO(path.read_bytes()))
    funcs = {sec: (n, size) for n, sec, pos, size, k in o.symbols if sec and k == 2 and pos == 0}
    section, = [sec for sec, (n, _) in funcs.items() if '5probe5start17h' in n]
    name, size = funcs[section]
    raw = o.data[section]
    require(size == len(raw), 'partial STT_FUNC')
    sym, = elf.get_section_by_name('.symtab').get_symbol_by_name(name)
    refs, labels, pointers = [], [], []
    for x, k, a, (s, sec, pos, length, _) in o.rela(section):
        ref = dict(offset=x, kind=k, addend=a, symbol=s)
        if k == 2 and sec.startswith('.rodata'):
            labels.append(o.data[sec][pos:pos+length].hex())
        if k == 2 and sec.startswith('.data.rel.ro'):
            require(pos == 0 and o.data[sec] == struct.pack('<4Q', 0, 152, 8, 0), 'vtable layout')
            for offset, kind, addend, target in o.rela(sec):
                require((kind, addend) == (1, 0), 'vtable RELA')
                pointers.append(dict(offset=offset, kind=kind, symbol=target[0],
                                     size=funcs[target[1]][1]))
        if k == 4 and sec:
            ref['callee_size'] = funcs[sec][1]
        refs.append(ref)
    require(labels == [s.hex() for s in LABELS.values()], 'source labels')
    require([p['offset'] for p in pointers] == [0, 24] and
            'FnOnce40call_once' in pointers[1]['symbol'], 'FnOnce')
    return dict(symbol=name, body=raw.hex(), size=size, relocations=refs, labels=labels,
                pointers=pointers, unwind=unwind['object_unwind'](elf, sym))


def bind(row, native):
    code = bytes.fromhex(row['body'])
    refs = row['relocations']
    score = v.bp.compare(code, native, refs)
    require(score['relocation_qualified'], 'instruction bytes')
    ins = base['proof']['decode'](native, START)
    ends = {i.address + i.size: i for i in ins}
    placed = bytearray(code)
    symbols = {}
    for ref, dest in zip(refs, ORDER, strict=True):
        off, sym = ref['offset'], ref['symbol']
        nxt = START + off + 4
        inst = ends[nxt]
        kind = 2 if dest in LABELS or dest == TABLE else 9 if dest in GOT or dest == COPY else 4
        require((ref['kind'], ref['addend']) == (kind, -4) and
                code[off:off+4] == bytes(4), 'RELA geometry')
        require((inst.mnemonic, inst.size) == {2: ('lea', 7), 9: ('call', 6),
                                               4: ('call', 5)}[kind], 'instruction boundary')
        if kind != 2:
            require(ROLES[dest] in sym, 'call role')
        require(symbols.setdefault(dest, sym) == sym, 'inconsistent alias')
        struct.pack_into('<i', placed, off, dest - nxt)
        ref.update(destination=dest, site=inst.address)
    require(len(set(symbols.values())) == len(symbols), 'folded endpoints')
    require(symbols[DROP] == row['pointers'][0]['symbol'], 'drop slot')
    require(placed == native, 'placement')
    return score


def compare(work):
    im = v.load_image()
    require(sha(im.blob) == v.TARGET_SHA256, 'node digest')
    elf = ELFFile(io.BytesIO(im.blob))
    frames = {r['start']: r for r in base['eh_frame_records'](im.blob, base['sections'](im.blob))[1]}
    frame = frames[START]
    require(frame['end'] == END, 'extent')
    rel = im.relative()
    unwind['check_unwind_slots'](elf, im.blob, rel)
    for slot, addr in {**GOT, TABLE: DROP, TABLE+24: CALL, 0x64e74b0: START}.items():
        require(rel[slot] == addr and addr in frames, 'R_RELATIVE destination')
    require(v.read(im, TABLE+8, 16) == struct.pack('<QQ', 152, 8), 'target layout')
    for address, label in LABELS.items():
        require(v.read(im, address, 16) == label, 'target label')
    dyn = elf.get_section_by_name('.rela.dyn')
    imp, = [r for r in dyn.iter_relocations() if r['r_offset'] == COPY]
    require((imp['r_info_type'], imp['r_addend']) == (6, 0) and
            elf.get_section(dyn['sh_link']).get_symbol(imp['r_info_sym']).name == 'memcpy', 'import')
    callers = []
    for owner, site in [(0x2af0660, 0x2af28dd), (0x2cbbbe0, 0x2cbdf6d)]:
        code = v.read(im, owner, frames[owner]['end']-owner)
        call, = [i for i in base['proof']['decode'](code, owner) if i.address == site]
        require(call.mnemonic == 'call' and call.bytes == b'\xff\x15'+struct.pack('<i', 0x64e74b0-site-6),
                'caller')
        callers.append(dict(start=owner, end=frames[owner]['end'], site=site, raw=call.bytes.hex()))
    row = extract(work/'first/pair')
    require(row == extract(work/'second/pair'), 'repeat')
    flat = extract(work/'first/flat')
    require(flat['size'] == 812 and len(flat['relocations']) == 25, 'flat control')
    native = v.read(im, START, END-START)
    score = bind(row, native)
    ordered = extract(work/'first/ordered')
    ordered['comparison'] = v.bp.compare(bytes.fromhex(ordered['body']), native, ordered['relocations'])
    require(ordered['comparison']['equal_non_relocation_bytes'] == 633, 'store-order control')
    cfi = unwind['check_unwind'](im.blob, elf, frame, row['unwind'])
    for i in range(len(native)):
        damaged = bytearray(native)
        damaged[i] ^= 1
        try:
            bind(row, damaged)
        except ValueError:
            continue
        raise ValueError(f'accepted flip at {i}')
    for ref in row['relocations'] + row['pointers']:
        if 'size' in ref:
            ref['destination'] = DROP if ref['offset'] == 0 else CALL
        if 'size' in ref or 'callee_size' in ref:
            dest = ref['destination']
            ref['target_size'] = frames[dest]['end'] - dest
    row.update(component='transport', function='start', start=START, end=END, frame=frame,
               source_offset=0, source_body_sha256=sha(bytes.fromhex(row['body'])),
               target_body_sha256=sha(native), target_hex=native.hex(), comparison=score, unwind=cfi)
    print('node115', v.TARGET_SHA256)
    print(hex(START), hex(END), 'raw', score['raw_equal_bytes'], '/', len(native),
          'outside RELA', score['equal_non_relocation_bytes'], '/', score['non_relocation_bytes'])
    print('placed', len(native), 'fields', len(ORDER), 'distinct', len(set(ORDER)),
          'CFI equal, LSDA', len(cfi['lsda_hex'])//2, 'rejected flips', len(native))
    print('callers', [hex(r['site']) for r in callers], 'vtable', hex(TABLE), 'flat', flat['size'])
    return dict(target_sha256=v.TARGET_SHA256, records=[row], got=GOT, memcpy=COPY,
                table=TABLE, callers=callers, caller_slot=0x64e74b0, flat=flat, one_unit=ordered)


def register(report):
    spec = importlib.util.spec_from_file_location(
        'forwarders', HERE.parent / 'RE-012-node115-channel-forwarder-workers/rebuild.py')
    reg = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(reg)
    reg.PACKET = reg.LINK.PACKET = HERE
    reg.LINK.REL = HERE.relative_to(base['ROOT']).as_posix()
    reg.LINK.ID = 'transport-forward-start'
    reg.LINK.FUNCTIONS = {'start': (START, 'Construct the metered input forwarding worker')}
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
    report = compare(args.work)
    for name, data in [('records.json', (json.dumps(report, indent=2, sort_keys=True)+'\n').encode()),
                       ('rebuilt.bin', bytes.fromhex(report['records'][0]['body']))]:
        if args.write:
            (HERE/name).write_bytes(data)
        require((HERE/name).read_bytes() == data, name)
    if args.register:
        register(report)
