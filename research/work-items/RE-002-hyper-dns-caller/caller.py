"""Full linked-vs-object comparison for the Hyper HttpConnector future, #115."""
from contextlib import ExitStack
import json
from pathlib import Path
import struct
import sys

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

sys.path.insert(0, 'research/work-items/RE-002-h1-reader-import')
from reader import SHA, bindings, compare, digest, frames, read, relocations, slots, text, unwind

HERE = Path(__file__).resolve().parent
Q = HERE.parent/'RE-002-hyper-remote-poll'
PREVIOUS = json.loads((Q/'records.json').read_bytes())['records'][-1]
VA = 0x17457f0
FRAME = frames[VA]
TARGET = read(VA, FRAME['end']-VA, '.text')
assert len(TARGET) == 10479
CS = Cs(CS_ARCH_X86, CS_MODE_64)
STARTS = {i.address for i in CS.disasm(TARGET, VA)}
with open('artifacts/node/115/hl-node', 'rb') as fp:
    node = ELFFile(fp)
    dyn = node.get_section_by_name('.dynsym')
    imports = {r['r_offset']: dyn.get_symbol(r['r_info_sym']).name
               for r in node.get_section_by_name('.rela.dyn').iter_relocations() if r['r_info_type'] == 6}


def fields(obj, sym):
    section, code, refs = text(obj, sym)
    for r in refs:
        i = r['offset']
        assert r['kind'] in (2, 4, 9, 22) and code[i:i+4] == bytes(4)
        if r['kind'] == 22:
            r['relaxation'] = 'gottpoff-ie-le'
    return section, code, refs


def check(body, row):
    assert (row['start'], row['end']) == (VA, FRAME['end'])
    assert row['frame'] == FRAME and row['target_body_sha256'] == digest(TARGET)
    assert digest(body) == row['source_body_sha256'] and len(body) == row['source_length']
    if row['units'] == 4:
        assert len(body) == {'set':10267, 'dns':10280}[row['mode']]
        return
    assert len(row['relocations']) == 262 and len(body) == len(TARGET)
    refs = row['relocations']
    metrics = compare(body, TARGET, refs)
    assert metrics['relocation_qualified'] and metrics['raw_equal_bytes'] == 9515
    assert metrics['equal_non_relocation_bytes'] == 9428
    assert all(row[k] == v for k, v in metrics.items())
    before = PREVIOUS['caller']
    assert compare(bytes.fromhex(before['object_hex']), TARGET, before['relocations'])[
        'non_relocation_difference_offsets'] == [10412, 10414]
    assert body[10406:10415] == TARGET[10406:10415] == bytes.fromhex('80bb23010000010f85')
    assert not compare(body, TARGET, refs[1:])['relocation_qualified']
    assert not compare(body, bytes([TARGET[0]^1])+TARGET[1:], refs)['relocation_qualified']
    tls, = [r for r in refs if r['kind'] == 22]
    assert tls['offset'] == 6474 and 'CONTEXT' in tls['symbol']
    assert TARGET[6471:6478].hex() == '49c7c5d0eeffff'
    for bad in (read(VA+1, len(body), '.text'), TARGET[:6473]+bytes([TARGET[6473]^1])+TARGET[6474:]):
        try:
            compare(body, bad, refs)
        except ValueError as err:
            assert 'Relaxation' in str(err)
        else:
            raise AssertionError('accepted changed TLS instruction')
    eh = FRAME['fde']
    raw = read(eh, int.from_bytes(read(eh, 4), 'little')+4, '.eh_frame')
    assert raw[16] == 4 and raw[21:].rstrip(b'\0') == bytes.fromhex(row['cfi']).rstrip(b'\0')
    assert read(FRAME['lsda'], 656).hex() == row['lsda']
    for j in row['jump']:
        site = 0x480414+j['offset']
        offset, = struct.unpack('<i', read(site, 4, '.rodata'))
        assert site+offset == VA+j['addend']
        assert 0x480414+j['base']+offset == j['case'] and j['case'] in STARTS
    for r in refs:
        if r['kind'] == 22:
            continue
        edge, = bindings(VA, TARGET, [r])
        assert all(r[k] == v for k, v in edge.items())
    vt = row['vtable']
    assert vt['drop']['relocation_qualified'] and vt['drop']['equal_non_relocation_bytes'] == 209
    assert slots[0x640e920] == VA and slots[0x640e908] == 0x174d9c0
    assert read(0x640e908, 32).hex() == vt['bytes']
    assert vt['drop']['target_body_sha256'] == digest(read(0x174d9c0, 257, '.text'))
    assert len(row['jump']) == 38 and len(row['helpers']) == 25
    misses = {k for k,v in row['helpers'].items() if not v.get('relocation_qualified')}
    common = {'0x1724020','0x2e8d9a0'}
    assert misses == common | ({'0x174ccc0'} if row['mode'] == 'set' else {'0x16f6f90','0x16f5e80','0x16fbe00'})
    poll = row['helpers']['0x16f6f90']
    if row['mode'] == 'set':
        assert poll['source_body_sha256'] == PREVIOUS['source_body_sha256']
        assert poll['relocation_qualified']
    else:
        assert poll['source_length'] == 4634


def measure(obj, section, code, refs, funcs):
    assert compare(code, TARGET, refs)['relocation_qualified']
    cfi, lsda = unwind(obj, section, len(code))
    edges, kids, tables = [], {}, set()
    table = '.rodata.'+section.removeprefix('.text.')
    for r in refs:
        if r['kind'] == 22:
            edges.append(r)
            continue
        e, = bindings(VA, TARGET, [r])
        edges.append(e)
        if r['symbol'] == table:
            assert e['destination'] == '0x480414'
            tables.add(e['addend']+4)
        if r['kind'] == 9 and int(e['destination'], 16) in imports:
            assert imports[int(e['destination'], 16)] == e['symbol']
            e['import'] = e['symbol']
        dst = e.get('relative', e['destination'])
        name = e['symbol'].removeprefix('.text.')
        a = int(dst, 16)
        if a not in frames or len(funcs.get(name, ())) != 1:
            continue
        if dst in kids:
            assert kids[dst]['symbol'] == name
            continue
        _, b, fields_ = fields(*funcs[name][0])
        t = read(a, frames[a]['end']-a, '.text')
        kid = dict(symbol=name, source_length=len(b), frame=frames[a], source_body_sha256=digest(b),
                   target_body_sha256=digest(t), relocations=fields_)
        if len(b) == len(t):
            kid.update(compare(b, t, fields_))
        kids[dst] = kid
    assert tables == {0, 16, 36, 64, 80, 100, 120, 136}
    jump = list(relocations(obj, table))
    for i, j in enumerate(jump):
        assert j['offset'] == 4*i and j['kind'] == 2 and j['symbol'] == section
        j['base'] = max(x for x in tables if x <= 4*i)
        j['case'] = VA+j['addend']-4*i+j['base']
    got = {r['offset']:r.get('relative') for r in edges if r['kind'] == 9}
    assert [got[i] for i in (1264, 1733, 1866, 5127)] == ['0x2e86b00','0x2e4f8b0','0x2e7c100','0x2e7db50']
    sites = [r['offset']-1 for r in edges if r.get('destination') == '0x16f6f90']
    assert sites == [2542, 3006, 3049, 3490] and all(code[i] == 0xe8 for i in sites)
    return dict(relocations=edges, helpers=kids, jump=jump, cfi=cfi.hex(), lsda=lsda.hex(),
                **compare(code, TARGET, refs))


def vtable(objects, symbol, funcs):
    matches = []
    for obj in objects:
        for section in obj.iter_sections():
            if not section.name.startswith('.rela.data.rel.ro.'):
                continue
            name = section.name[5:]
            rs = list(relocations(obj, name))
            if any(r['symbol'] == symbol for r in rs):
                matches.append((obj.get_section_by_name(name).data(), rs))
    (data, refs), = matches
    assert data == struct.pack('<4Q', 0, 3744, 8, 0)
    assert [(r['offset'],r['kind'],r['addend']) for r in refs] == [(0,1,0),(24,1,0)]
    assert refs[1]['symbol'] == symbol
    (drop_obj, sym), = funcs[refs[0]['symbol']]
    sec, code, fields_ = fields(drop_obj, sym)
    target = read(0x174d9c0, frames[0x174d9c0]['end']-0x174d9c0, '.text')
    assert len(target) == len(code) == 257
    drop = dict(symbol=sym.name, frame=frames[0x174d9c0], relocations=fields_,
                source_body_sha256=digest(code), target_body_sha256=digest(target),
                **compare(code, target, fields_))
    return dict(bytes=data.hex(), refs=refs, drop=drop)


def compile_result(mode, units, rep):
    d = Path(f'work/i27{mode}root')
    assert (d/'Cargo.lock').read_bytes() == (Q/'probe.lock').read_bytes()
    with ExitStack() as stack:
        funcs, objects = {}, []
        for path in sorted((d/f'{rep}-{units}').glob('*.rcgu.o')):
            obj = ELFFile(stack.enter_context(path.open('rb')))
            objects.append(obj)
            for sym in obj.get_section_by_name('.symtab').iter_symbols():
                if sym['st_size'] and sym['st_info']['type'] == 'STT_FUNC':
                    funcs.setdefault(sym.name, []).append((obj, sym))
        (obj, sym), = [(o,s) for name, pairs in funcs.items() if name.startswith('_ZN117_$LT$hyper..client')
                       and 'HttpConnector' in name and '4call28_' in name for o,s in pairs]
        sec, body, refs = fields(obj, sym)
        row = dict(start=VA, end=FRAME['end'], mode=mode, units=units, frame=FRAME, symbol=sym.name, relocations=refs,
                   source_length=len(body), source_body_sha256=digest(body), target_body_sha256=digest(TARGET),
                   sources={p:digest((d/p).read_bytes()) for p in (
                       'src/lib.rs', 'src/main.rs', 'hyper-fork/src/client/connect/http.rs')})
        assert row['sources']['hyper-fork/src/client/connect/http.rs'] == PREVIOUS['sources']['hyper-fork/src/client/connect/http.rs']
        if units == 3:
            row.update(measure(obj, sec, body, refs, funcs), vtable=vtable(objects, sym.name, funcs))
        return body, row


def main():
    args = sys.argv[1:]
    assert args in ([], ['--write'], ['--replay'])
    blob, records = bytearray(), []
    data, path = HERE/'bodies.bin', HERE/'records.json'
    print('Linux x86-64 node #115', SHA)
    for mode, n in [('set',3), ('dns',3), ('set',4), ('dns',4)]:
        if args == ['--replay']:
            r = json.loads(path.read_bytes())['records'][len(records)]
            body = data.read_bytes()[len(blob):len(blob)+r['source_length']]
        else:
            body, r = compile_result(mode, n, 'a')
            assert (body, r) == compile_result(mode, n, 'b')
            r['source_offset'] = len(blob)
        assert (mode, n, len(blob)) == (r['mode'], r['units'], r['source_offset'])
        check(body, r)
        records.append(r)
        blob.extend(body)
        print(mode, n, hex(VA), len(body), r['source_body_sha256'], r.get('raw_equal_bytes'),
              r.get('equal_non_relocation_bytes'), len(r.get('jump', [])))
        for dst, k in sorted(r.get('helpers', {}).items()):
            print(' ', dst, k['source_length'], k['frame']['end']-k['frame']['start'], k.get('relocation_qualified', False))
    for out, val in [(data, bytes(blob)), (path, (json.dumps(dict(target_sha256=SHA, records=records),
                                                              sort_keys=True, separators=(',', ':'))+'\n').encode())]:
        if args == ['--write']:
            out.write_bytes(val)
        else:
            assert out.read_bytes() == val


if __name__ == '__main__':
    main()
