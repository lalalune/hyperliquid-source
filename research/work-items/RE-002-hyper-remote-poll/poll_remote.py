"""Static #115 comparisons of the HttpConnector remote poll and its caller edges."""
from contextlib import ExitStack
from pathlib import Path
import json
import struct
import sys

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

sys.path.insert(0, 'research/work-items/RE-002-h1-reader-import')
from reader import SHA, bindings, compare, constant, digest, frames, inspect, read, relocations, slots, text, unwind

HERE = Path(__file__).resolve().parent
POLL, PARENT = 0x16f6f90, 0x17457f0
FILE = b'hyper-fork/src/client/connect/http.rs'
CS = Cs(CS_ARCH_X86, CS_MODE_64)
TARGET = read(POLL, frames[POLL]['end']-POLL, '.text')
assert len(TARGET) == 3878
with open('artifacts/node/115/hl-node', 'rb') as fp:
    node = ELFFile(fp)
    tls, = [s for s in node.iter_segments() if s['p_type'] == 'PT_TLS']
    assert tls['p_memsz'] == 0x1180 and tls['p_align'] == 16
    dyn = node.get_section_by_name('.dynsym')
    imports = {r['r_offset']: dyn.get_symbol(r['r_info_sym']).name
               for r in node.get_section_by_name('.rela.dyn').iter_relocations()
               if r['r_info_type'] == 6}


def root_fields(elf, sym):
    section, body, fields = text(elf, sym)
    assert all(body[r['offset']:r['offset']+4] == bytes(4) for r in fields)
    for r in fields:
        if r['kind'] == 22:
            assert 'tokio7runtime7context7CONTEXT' in r['symbol'] and r['addend'] == -4
            r['relaxation'] = 'gottpoff-ie-le'
        else:
            assert r['kind'] in (2, 4, 9)
    return section, body, fields


def edges(elf, section, body, fields, funcs):
    result, children, lines, events = [], {}, set(), set()
    table = '.rodata.'+section.removeprefix('.text.')
    for r in fields:
        i, name = r['offset'], r['symbol']
        if r['kind'] == 22:
            assert i == 1612 and struct.unpack_from('<i', TARGET, i)[0] == -0x1130
            result.append(dict(r, source_instruction=body[i-3:i+4].hex(),
                               target_instruction=TARGET[i-3:i+4].hex(), pt_tls_offset=0x50))
            continue
        edge, = bindings(POLL, TARGET, [r])
        result.append(edge)
        addr = int(edge['destination'], 16)
        if r['kind'] == 9:
            if addr in imports:
                assert imports[addr] == name
                edge['import'] = name
                continue
            addr = slots[addr]
            if '__CALLSITE' in name:
                meta = slots[addr]
                line, = struct.unpack('<I', read(meta+12, 4))
                label = b'event z_forks/'+FILE+b':'+str(line).encode()
                assert slots[meta+64] == addr and read(slots[meta+16], len(label)) == label
                owner, = {o for group in funcs.values() for o, _ in group
                          if o.get_section_by_name('.data.'+name)}
                ref, = relocations(owner, '.data.'+name)
                assert ref['offset'] == 0 and ref['kind'] == 1
                symbol = ref['symbol']
                refs = {v['offset']: v for v in relocations(owner, '.data.rel.ro.'+symbol)}
                assert refs[64]['symbol'] == name and refs[64]['kind'] == 1
                assert constant(owner, symbol)[:16] == read(meta, 16)
                assert constant(owner, refs[16]['symbol']) == b'event '+FILE+b':'+str(line).encode()
                edge.update(event=label.decode(), metadata=meta, object_metadata=symbol)
                events.add(line)
                continue
            assert addr in frames or ('MAX_LEVEL' in name and addr == 0x64fee60)
        if addr in frames:
            pairs = funcs.get(name.removeprefix('.text.'), [])
            if len(pairs) > 1 or name.startswith('.text.'):
                pairs = [(o, s) for o, s in pairs if o is elf]
            if len(pairs) == 1 and hex(addr) not in children:
                _, children[hex(addr)] = inspect(*pairs[0], addr)
        elif name == table:
            assert addr == 0x47d4ac
        elif i in (589, 602, 1230, 3338, 3394, 3409, 3431, 3458):
            n, line, col = struct.unpack_from('<QII', constant(elf, name), 8)
            assert n == len(FILE)
            assert read(addr+8, 16) == struct.pack('<QII', n+8, line, col)
            assert read(slots[addr], n+8) == b'z_forks/'+FILE
            lines.add((line, col))
            edge.update(line=line, column=col)
        elif i in (2472, 2820):
            val = constant(elf, name)
            assert val == read(addr, 32) == struct.pack('<4Q', 0, 16, 8, 0)
            method, = relocations(elf, name)
            assert method['kind'] == 1 and method['offset'] == 24 and slots[addr+24] in frames
            edge.update(method=method['symbol'], method_va=slots[addr+24])
        elif r['kind'] == 2 and i != 3331:
            val = constant(elf, name)
            assert val and val == read(addr, len(val), '.rodata')
            edge['literal_hex'] = val.hex()
    assert lines == {(558, 85), (700, 32), (698, 8), (580, 21), (576, 21)}
    assert events == {576, 580}
    assert [e['addend'] for e in result if e['symbol'] == table] == [-4, 12, 12]
    jump = list(relocations(elf, table))
    assert len(jump) == 9
    starts = {ins.address for ins in CS.disasm(TARGET, POLL)}
    for j, edge in enumerate(jump):
        assert edge['offset'] == j*4 and edge['kind'] == 2 and edge['symbol'] == section
        site = 0x47d4ac+j*4
        offset, = struct.unpack('<i', read(site, 4, '.rodata'))
        assert site+offset == POLL+edge['addend']
        case = site+offset-4*(j if j < 4 else j-4)
        assert case in starts
        edge['case'] = hex(case)
    return result, children, jump


def positive(obj, section, body, fields, funcs, row):
    assert len(fields) == 94
    row.update(compare(body, TARGET, fields))
    assert row['relocation_qualified'] and row['non_relocation_bytes'] == 3499
    assert not compare(body, bytes([TARGET[0]^1])+TARGET[1:], fields)['relocation_qualified']
    assert not compare(body, TARGET, fields[1:])['relocation_qualified']
    for bad in (read(POLL+1, 3878, '.text'), TARGET[:1611]+bytes([TARGET[1611]^1])+TARGET[1612:]):
        try:
            compare(body, bad, fields)
        except ValueError as err:
            assert 'Relaxation' in str(err)
        else:
            raise AssertionError('accepted a changed TLS instruction')
    cfi, lsda = unwind(obj, section, len(body))
    frame = frames[POLL]
    eh = frame['fde']
    raw = read(eh, int.from_bytes(read(eh, 4), 'little')+4, '.eh_frame')
    assert raw[16] == 4 and raw[21:].rstrip(b'\0') == cfi.rstrip(b'\0')
    assert len(lsda) == 236 and read(frame['lsda'], len(lsda)) == lsda
    calls = [i.address for i in CS.disasm(read(PARENT, frames[PARENT]['end']-PARENT, '.text'), PARENT)
             if i.mnemonic == 'call' and i.bytes[0] == 0xe8 and
             i.address+5+struct.unpack('<i', i.bytes[1:])[0] == POLL]
    assert calls == [0x17461de, 0x17463ae, 0x17463d9, 0x1746592]
    rels, kids, jump = edges(obj, section, body, fields, funcs)
    assert len(kids) == 12
    assert {k for k, v in kids.items() if not v.get('relocation_qualified')} == {'0x2e8d9a0'}
    (caller, fn), = [pair for key, group in funcs.items() if key.startswith('_ZN117_$LT$hyper..client')
                     and '4call28_' in key for pair in group if pair[1]['st_size'] > 10000]
    _, caller_bytes, refs = text(caller, fn)
    sites = [e['offset']-1 for e in refs if e['symbol'] == row['symbol'] and e['kind'] == 4]
    assert len(sites) == 4 and all(caller_bytes[i] == 0xe8 for i in sites)
    row['caller'] = dict(symbol=fn.name, sites=sites, size=len(caller_bytes), sha256=digest(caller_bytes))
    if row['mode'] == 'late':
        parent = read(PARENT, frames[PARENT]['end']-PARENT, '.text')
        assert len(caller_bytes) == len(parent) == 10479
        field, = [r for r in refs if r['kind'] == 22]
        assert field['offset'] == 6474 and 'CONTEXT' in field['symbol']
        field['relaxation'] = 'gottpoff-ie-le'
        checked = compare(caller_bytes, parent, refs)
        assert checked['non_relocation_difference_offsets'] == [10412, 10414]
        assert caller_bytes[10406:10415].hex() == '80bb23010000000f84'
        assert parent[10406:10415].hex() == '80bb23010000010f85'
        assert [PARENT+i for i in sites] == calls
        row['caller'].update(checked, relocations=refs, target_sha256=digest(parent),
                             object_hex=caller_bytes.hex())
    row.update(relocations=rels, helpers=kids, jump=jump, parent=frames[PARENT], calls=calls,
               object_cfi=cfi.hex(), target_cfi=raw[21:].hex(), lsda=lsda.hex())


def one(mode, n, rep):
    d = Path('work/i27pin-'+mode)
    assert (d/'Cargo.lock').read_bytes() == (HERE/'probe.lock').read_bytes()
    with ExitStack() as stack:
        funcs = {}
        for path in sorted((d/f'{rep}-{n}').glob('*.rcgu.o')):
            obj = ELFFile(stack.enter_context(path.open('rb')))
            for s in obj.get_section_by_name('.symtab').iter_symbols():
                if s['st_size'] and s['st_info']['type'] == 'STT_FUNC':
                    funcs.setdefault(s.name, []).append((obj, s))
        (obj, sym), = [(o, s) for name, pairs in funcs.items()
                       if name.startswith('_ZN72_$LT$core..pin..Pin') and '4poll17h' in name
                       for o, s in pairs if s['st_size'] > 2900]
        section, body, fields = root_fields(obj, sym)
        row = dict(mode=mode, units=n, symbol=sym.name, source_body_sha256=digest(body),
                   source_length=len(body), start=POLL, end=frames[POLL]['end'], frame=frames[POLL],
                   target_body_sha256=digest(TARGET), relocations=fields,
                   sources={p:digest((d/p).read_bytes()) for p in (
                       'src/lib.rs', 'src/main.rs', 'hyper-fork/src/client/connect/http.rs')})
        assert len(body) == {('remote', 3):3878, ('remote', 2):3820,
                             ('event', 3):4910, ('binary', 3):3878, ('late', 3):3878}[mode, n]
        if mode == 'binary':
            row.update(compare(body, TARGET, fields))
            assert row['non_relocation_difference_offsets'] == [24, 25, 26, 27, 28, 29, 32, 3092, 3302, 3305]
        elif len(body) == len(TARGET):
            positive(obj, section, body, fields, funcs, row)
        else:
            row['extent_mismatch'] = True
        if n == 2:
            row['siblings'] = []
            for a in (0x15aeae0, 0x2b11c60):
                other = read(a, frames[a]['end']-a, '.text')
                control = compare(body, other, fields)
                assert not control['relocation_qualified']
                row['siblings'].append(dict(start=a, frame=frames[a], sha256=digest(other), **control))
        return body, row


def emit(name, data):
    if sys.argv[1:] == ['--write']:
        (HERE/name).write_bytes(data)
    else:
        assert sys.argv[1:] == [] and (HERE/name).read_bytes() == data


print('Linux x86-64 node #115', SHA)
blob, rows = bytearray(), []
for mode, n in [('remote', 3), ('remote', 2), ('event', 3), ('binary', 3), ('late', 3)]:
    body, row = one(mode, n, 'a')
    assert (body, row) == one(mode, n, 'b')
    row['source_offset'] = len(blob)
    blob.extend(body)
    rows.append(row)
    print(mode, n, hex(POLL), len(body), row['source_body_sha256'], row.get('raw_equal_bytes'),
          row.get('non_relocation_bytes'), len(row['relocations']))
    for va, r in row.get('helpers', {}).items():
        print(' ', va, r['source_length'], r['end']-r['start'], r.get('relocation_qualified', False))
    for r in row.get('siblings', []):
        print(' ', hex(r['start']), r['raw_equal_bytes'], len(r['non_relocation_difference_offsets']))
emit('bodies.bin', blob)
emit('records.json', (json.dumps(dict(target_sha256=SHA, records=rows), sort_keys=True,
                                  separators=(',', ':'))+'\n').encode())
