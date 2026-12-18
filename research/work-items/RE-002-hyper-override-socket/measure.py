"""Check the three fork bodies, selectors, socket setup and compiler controls on #115."""
from contextlib import ExitStack
from pathlib import Path
import json
import struct
import sys

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

sys.path.insert(0, 'research/work-items/RE-002-h1-reader-import')
from reader import SHA, compare, constant, digest, frames, inspect, read, relocations, slots, text

HERE = Path(__file__).resolve().parent
BASE = HERE.parent / 'RE-002-tls-override-call'
SELECT, REMOTE, SOCKET = 0x2e7c100, 0x2e7d9e0, 0x2e7db50
NAMES = ('13ConnectingTcp3new17h', '19ConnectingTcpRemote3new17h', '4http7connect17h')
SIZES = {'addresses': (5385, 367, 3229), 'adjacent': (5385, 367, 3229),
         'ordered': (5385, 367, 3229), 'override': (5385, 367, 3229),
         'stock': (1443, 294, 3223), 'shared': (5207, 380, 3229), 'quiet': (5385, 367, 1585)}
CS = Cs(CS_ARCH_X86, CS_MODE_64)
FILE = b'hyper-fork/src/client/connect/http.rs'
with open('artifacts/node/115/hl-node', 'rb') as fp:
    node = ELFFile(fp)
    dyn = node.get_section_by_name('.dynsym')
    imports = {r['r_offset']: dyn.get_symbol(r['r_info_sym']).name
               for r in node.get_section_by_name('.rela.dyn').iter_relocations()
               if r['r_info_type'] == 6}


def incoming(a):
    result = []
    for start in (0x17457f0, 0x16f6f90, SELECT):
        raw = read(start, frames[start]['end']-start, '.text')
        for ins in CS.disasm(raw, start):
            if ins.mnemonic != 'call':
                continue
            site = ins.address
            if ins.bytes[0] == 0xe8:
                slot = None
                dest = site + 5 + struct.unpack('<i', ins.bytes[1:])[0]
            elif ins.bytes[:2] == b'\xff\x15':
                slot = site + 6 + struct.unpack('<i', ins.bytes[2:])[0]
                dest = slots.get(slot)
            else:
                continue
            if dest == a:
                result.append(dict(parent=start, site=site, slot=slot, instruction=ins.bytes.hex()))
    assert [r['site'] for r in result] == {
        SELECT: [0x1745f38], REMOTE: [0x2e7cf35, 0x2e7d0a5, 0x2e7d1d4, 0x2e7d252],
        SOCKET: [0x1746bf5, 0x16f728a]}[a]
    return result


def event(obj, label, addr):
    edge, = relocations(obj, label)
    assert (edge['offset'], edge['kind'], edge['addend']) == (0, 1, 0)
    assert constant(obj, label) == read(addr, 24)
    name = edge['symbol']
    meta = slots[addr]
    prefix = constant(obj, name)[:16]
    assert prefix == read(meta, 16)
    line, = struct.unpack_from('<I', prefix, 12)
    links = {x['offset']: x for x in relocations(obj, name)}
    assert links[64]['symbol'] == label and slots[meta+64] == addr
    assert constant(obj, links[16]['symbol']) == b'event '+FILE+b':'+str(line).encode()
    target = b'event z_forks/'+FILE+b':'+str(line).encode()
    assert read(slots[meta+16], len(target)) == target
    return dict(line=line, metadata=meta, text=target.decode())


def follow(obj, row, funcs):
    a = row['start']
    row['incoming'] = incoming(a)
    locations, events = set(), set()
    helpers = row['helpers'] = {}
    for r in row['relocations']:
        off, label, kind = r['offset'], r['symbol'], r['kind']
        addr = int(r['destination'], 16)
        if kind == 9:
            if addr in imports:
                assert imports[addr] == label
                r['import'] = label
            else:
                assert slots[addr] in frames or (slots[addr] == 0x64fee60 and 'MAX_LEVEL' in label)
            continue
        if kind == 4 or addr in frames:
            if addr == REMOTE:
                assert 'ConnectingTcpRemote3new' in label
            elif addr == 0x63f0a50:
                assert label == '_Unwind_Resume'
            else:
                assert addr in frames
                key = label.removeprefix('.text.').removeprefix('unlikely.')
                pairs = funcs.get(key, [])
                if label.startswith('.text.'):
                    pairs = [(o, s) for o, s in pairs if o is obj]
                if len(pairs) == 1 and hex(addr) not in helpers:
                    _, body, fields = text(*pairs[0])
                    if fields:
                        _, child = inspect(*pairs[0], addr)
                    else:
                        target = read(addr, frames[addr]['end']-addr, '.text')
                        assert body == target and body != read(addr+1, len(body), '.text')
                        child = dict(start=addr, end=addr+len(body), source_length=len(body),
                                     source_body_sha256=digest(body), symbol=key,
                                     **compare(body, target, []))
                    helpers[hex(addr)] = child
            continue
        assert kind == 2 and r['addend'] == ({487: 5, 590: 12, 1443: 12, 1832: 12, 2236: 12}.get(off, -4) if a == SOCKET else -4)
        if '__CALLSITE' in label:
            r['event'] = event(obj, label, addr)
            events.add(r['event']['line'])
        elif addr in (0x645a110, 0x645a128, 0x645a230, 0x645a590, 0x645a5a8, 0x645a5c0, 0x645a5d8):
            value = constant(obj, label)
            n, line, col = struct.unpack_from('<QII', value, 8)
            assert n == len(FILE)
            section = obj.get_section_by_name(label)
            edge, = relocations(obj, section.name)
            assert edge['offset'] == 0 and edge['kind'] == 1
            assert constant(obj, edge['symbol'])[edge['addend']:][:n+1] == FILE+b'\0'
            assert read(slots[addr], n+8) == b'z_forks/'+FILE
            assert read(addr+8, 16) == struct.pack('<QII', n+8, line, col)
            locations.add((line, col))
            r.update(line=line, column=col)
        elif addr == 0x645a210:
            value = constant(obj, label)
            assert value == read(addr, 32) == struct.pack('<4Q', 0, 16, 8, 0)
            method, = relocations(obj, label)
            assert method['offset'] == 24 and method['kind'] == 1
            assert slots[addr+24] == 0x5d00090 and 0x5d00090 in frames
            r.update(method=method['symbol'], method_va=slots[addr+24])
        elif addr not in slots and off != 2596:
            value = constant(obj, label)
            assert value and value == read(addr, len(value), '.rodata')
            r['literal_hex'] = value.hex()
    assert locations == {SELECT: {(494, 21), (515, 28)}, REMOTE: {(546, 55)},
                         SOCKET: {(648, 13), (681, 13), (687, 13), (693, 13)}}[a]
    if a == SOCKET:
        assert events == {648, 681, 687, 693}
        assert helpers['0x5c68610']['relocation_qualified']
    if a == SELECT:
        assert [a+r['offset']-1 for r in row['relocations'] if r['destination'] == hex(REMOTE)] == [
            x['site'] for x in incoming(REMOTE)]


def measure(mode, rep):
    d = Path('work/i27socket-'+mode)
    assert (d/'Cargo.lock').read_bytes() == (BASE/'probe.lock').read_bytes()
    with ExitStack() as stack:
        funcs = {}
        for p in sorted((d/rep).glob('*.rcgu.o')):
            obj = ELFFile(stack.enter_context(p.open('rb')))
            for sym in obj.get_section_by_name('.symtab').iter_symbols():
                if sym['st_info']['type'] == 'STT_FUNC' and sym['st_size']:
                    funcs.setdefault(sym.name, []).append((obj, sym))
        rows, blob = [], bytearray()
        for a, key, size in zip((SELECT, REMOTE, SOCKET), NAMES, SIZES[mode]):
            (obj, sym), = [pair for name, pairs in funcs.items() if key in name for pair in pairs]
            body, row = inspect(obj, sym, a)
            assert len(body) == size
            row.update(mode=mode, source_offset=len(blob),
                       http_sha256=digest((d/'hyper-fork/src/client/connect/http.rs').read_bytes()))
            if mode in ('addresses', 'adjacent', 'ordered'):
                assert row['relocation_qualified']
                follow(obj, row, funcs)
                if a == SELECT:
                    for va, child in row['helpers'].items():
                        assert child['relocation_qualified'] == (mode != 'ordered' or va != '0x2e7bfc0')
                    assert len(row['helpers']) == 7
                    label = row['helpers']['0x2e7bfc0']['symbol']
                    drop, = [pair for pair in funcs[label] if pair[0] is obj]
                    raw = text(*drop)[1]
                    assert len(raw) == 52
                    row['helpers']['0x2e7bfc0']['raw_hex'] = raw.hex()
            elif 'extent_mismatch' not in row:
                if a == REMOTE:
                    diffs = row['non_relocation_difference_offsets']
                    assert len(diffs) == 24 and min(diffs) >= 212 and max(diffs) < 236
                else:
                    assert row['relocation_qualified']
            blob.extend(body)
            rows.append(row)
    return bytes(blob), rows


def emit(name, data):
    if sys.argv[1:] == ['--write']:
        (HERE/name).write_bytes(data)
    else:
        assert not sys.argv[1:] and (HERE/name).read_bytes() == data


print('Linux x86-64 node #115', SHA)
records = []
for mode in SIZES:
    blob, rows = measure(mode, 'a')
    assert (blob, rows) == measure(mode, 'b')
    if mode == 'addresses':
        best = blob
    elif mode in ('ordered', 'adjacent'):
        assert blob == best
    if mode not in ('addresses', 'adjacent'):
        emit(mode+'.bin', blob)
    for r in rows:
        r['blob'] = 'ordered.bin' if mode in ('addresses', 'adjacent') else mode+'.bin'
        print(mode, hex(r['start']), r['source_length'], r.get('raw_equal_bytes'),
              r.get('non_relocation_bytes'), len(r['relocations']), r.get('relocation_qualified'),
              r['source_body_sha256'])
        for addr, child in r.get('helpers', {}).items():
            print('  ', addr, child['source_length'], child['end']-child['start'],
                  child.get('relocation_qualified', False))
    records.extend(rows)
doc = dict(target_sha256=SHA, lock=digest((BASE/'probe.lock').read_bytes()), records=records)
emit('records.json', (json.dumps(doc, sort_keys=True, separators=(',', ':'))+'\n').encode())
