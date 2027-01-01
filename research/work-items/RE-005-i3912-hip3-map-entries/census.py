"""RE-005 #3912. MessagePack map entries under Hip3DeployAction."""
import argparse
import json
from pathlib import Path
import struct
import sys

from elftools.elf.elffile import ELFFile

ROOT = Path.cwd()
HERE = Path(__file__).resolve().parent
BASE = ROOT/'research/work-items'
sys.path.insert(0, str(BASE/'RE-005-i3912-settlement-iterator'))
from census import R, frame, operands
from byte_progress import require, digest, compare
from vaults_registry_i3925 import load, upsert_windows


def extract(folder):
    return {n: (p, b, r) for p in sorted(folder.glob('*.o')) if p.read_bytes()[:4] == b'\x7fELF'
            for n, b, r in R.read_object(p)[0]}


# Outer FDE, arm call, tagged writer, entry call, key writers, sequence writers.
VEC, STR = 0x57cf5d0, 0x57cf860
LOC, PANIC = 0x64a46c8, 0x64df520
SITES = {
    0x5309180: (0x519b9c0, 0x519c21f, 0x51251a0, 0x5125236, VEC, 0x52cd710, 0x52cd710),
    0x5309610: (0x519b9c0, 0x519c4dc, 0x512eff0, 0x512f086, VEC, 0x52ae8f0, 0x52ae8f0),
    0x530c5c0: (0x519ac40, 0x519b75c, 0x51265c0, 0x512666a, STR, 0x52d98f0, 0x52ae8f0),
    0x530ecd0: (0x519ac40, 0x519b49f, 0x511ced0, 0x511cf7a, STR, 0x52c69b0, 0x52cd710),
}


def cap_path(im):
    require(im.at(0x52c6b73, 4) == bytes.fromhex('498d4528')
            and im.at(0x52c6b7f, 4) == bytes.fromhex('4d8d6518')
            and im.at(0x52c6cc9, 12) == bytes.fromhex('41833c24017520498b542408')
            and im.at(0x52c6cdb, 1) == b'\xe8' and im.operand(0x52c6cdb, 1) == 0x57d00b0
            and im.at(0x52c6d11, 4) == bytes.fromhex('c60430c0'), 'direct optional word')
    # In the buffered collector, check ring stride, value offset and both tuple calls.
    require(im.at(0x52cd8e9, 16) == bytes.fromhex('488d482848898c24a8000000488d5018'), '40,24')
    for pc in (0x52cd88b, 0x52cd925):
        require(im.at(pc, 1) == b'\xe8' and im.operand(pc, 1) == 0x5312eb0, 'pair')
    require(im.at(0x5312fe4, 10) == bytes.fromhex('837d0001754c488b5508')
            and im.at(0x5312ff6, 1) == b'\xe8' and im.operand(0x5312ff6, 1) == 0x57cfd20
            and im.at(0x531304a, 4) == bytes.fromhex('c60430c0'), 'optional unsigned')


def fixed(im, a, fn):
    _, b, r = fn
    c = compare(b, im.body(a), [m for m, _ in r])
    require(c['relocation_qualified'], hex(a))
    return c['non_relocation_bytes']


def child(fn, offset):
    (v,) = [v for m, (k, v) in fn[2] if m['offset'] == offset and m['kind'] == 4 and k == 'symbol']
    return v


def follow(im, fs, a):
    root, site, wrapper, call, key, _, _ = SITES[a]
    index, label = (7, b'setOpenInterestCaps') if a in (0x530ecd0, 0x5309180) else (13, b'setDeployerFees')
    table = im.operand(root+24, 3)
    arm = table + struct.unpack('<i', im.at(table+4*index, 4))[0]
    require(arm == site-39 and im.at(arm, 4) == bytes.fromhex('4983c608')
            and im.at(im.operand(arm+11, 3), len(label)) == label
            and im.at(site-2, 2) == bytes([0x6a, len(label)]), 'key')
    for base, pc, dest in [(root, site, wrapper), (wrapper, call, a)]:
        require(base <= pc and pc+5 <= im.ends[base] and im.at(pc, 1) == b'\xe8'
                and im.operand(pc, 1) == dest, 'caller')
    # The two outer serializers share fixed bytes. Distinguish them using the
    # first write_str call versus the common buffered writer in the entry.
    candidates = []
    for n, fn in fs.items():
        if 'Hip3DeployAction$GT$9serialize' not in n or len(fn[1]) != 3447:
            continue
        tagged = child(fn, site-root+1)
        require('25serialize_newtype_variant' in tagged, 'tagged writer')
        middle = fs[tagged]
        entries = [(m['offset'], v) for m, (k, v) in middle[2]
                   if k == 'symbol' and '15serialize_entry' in v]
        _, (off, symbol) = entries
        r = fs[symbol][2]
        if (r[0][1] == r[1][1]) != (key == VEC):
            continue
        require(off == call-wrapper+1 and child(middle, off) == symbol, 'entry offset')
        candidates.append((symbol, dict(root=root, root_fixed=fixed(im, root, fn),
                          table=table, index=index, label=label.decode(), outer_call=site,
                          wrapper=wrapper, entry_call=call, wrapper_size=len(im.body(wrapper)),
                          compiled_size=len(middle[1]), compiled_offset=off,
                          wrapper_fixed=fixed(im, wrapper, middle))))
    (entry,) = candidates
    return entry


def witness(im, dest):
    raw = im.body(dest)
    if dest in (STR, VEC):
        p = BASE/'RE-002-node115-rmp-encode-link'
        report = json.loads((p/'linked-comparison.json').read_bytes())
        row, = [r for r in report['records'] if r['id'].endswith(f'-{dest:x}')]
        off = row['offset']
        data = (p/'linked-code.bin').read_bytes()[off:off+row['length']]
        require(report['target_sha256'] == R.SHA and '9write_str17' in row['symbol']
                and data == raw and digest(data) == row['sha256'], 'linked write_str')
        for field in row['fields']:
            require(im.operand(dest, field['offset']) == field['destination'], 'write_str operand')
        return len(raw)
    p = BASE/'RE-002-node115-vendored-p20-rmp-containers'
    row, = [r for r in json.loads((p/'census.json').read_bytes())['records'] if r['start'] == dest]
    off = row['source_offset']
    b = (p/'bodies.bin').read_bytes()[off:off+len(raw)]
    c = compare(b, raw, row['relocations'])
    require(digest(b) == row['source_body_sha256'] and c['relocation_qualified']
            and '11collect_seq' in row['symbol'], 'separate collect_seq')
    return c['non_relocation_bytes']


def location(obj, sym, im, rel):
    sec = obj.get_section(sym['st_shndx'])
    r, = obj.get_section_by_name('.rela'+sec.name).iter_relocations()
    require((r['r_offset'], r['r_info_type'], r['r_addend']) == (0, 1, 0), 'path relocation')
    path = obj.get_section_by_name('.symtab').get_symbol(r['r_info_sym'])
    n, line, col = struct.unpack('<QII', sec.data()[8:])
    src = obj.get_section(path['st_shndx']).data()[path['st_value']:][:n]
    size, tl, tc = struct.unpack('<QII', im.at(LOC+8, 16))
    suffix = b'rmp-serde/src/encode.rs'
    require(src.endswith(suffix) and im.at(rel[LOC], size).endswith(suffix)
            and (line, col) == (tl, tc) == (525, 17), 'overflow location')
    return suffix.decode()+' 525:17'


# The borrowed writers have one more edge to check before the collector.
MARGIN = {
    0x529f210: (12, b'setMarginModes', 0x519b0cd, 0x511ff90, 0x512003a, 0x5309f90, 0x530a13e),
    0x52df390: (6, b'setMarginTableIds', 0x519b791, 0x5121a00, 0x5121aaa, 0x530cfe0, 0x530d18e),
}
LITERALS = {0x93a37f: b'noCross', 0x93a379: b'normal', 0x93a386: b'strictIsolated'}
SLOTS = {0x64df480: ('_rjem_malloc', 0x6355830), 0x64df4a0: ('_rjem_sdallocx', 0x635de30),
         PANIC: ('panic_const_add_overflow', 0x1681da0), 0x64df498: ('handle_error', 0x141e264)}
CALLS = {0x57ceba0: 'write_array_len', 0x5134c20: '4next', 0x513a520: '4next',
         0x53146f0: '9serialize', 0x53152d0: '9serialize', STR: 'write_str', 0x57d00b0: 'write_uint',
         0x5324f50: 'SerializeTuple$GT$3end', 0x5963650: 'finish_grow', 0x5963a10: 'do_reserve_and_handle',
         0x5306e90: 'SerializeSeq$GT$3end', 0x63f0a50: '_Unwind_Resume'}


def margin_edges(im, fs, addr, rel):
    modes = addr == 0x529f210
    sequence = [0x57ceba0, 0x64df480, 0x5134c20 if modes else 0x513a520,
                0x53146f0 if modes else 0x53152d0, STR]
    sequence += [0x93a37f, STR, 0x93a379, STR, 0x93a386, STR] if modes else [0x57d00b0]
    sequence += [0x5324f50, 0x5963650, 0x5963a10, 0x5963650, 0x5963a10,
                 0x5306e90, 0x64df4a0, LOC, PANIC, 0x64df498, 0x64df4a0, 0x63f0a50]
    idx, label, site, wrapper, entry_call, entry, call = MARGIN[addr]
    root = 0x519ac40
    table = im.operand(root+24, 3)
    arm = table + struct.unpack('<i', im.at(table+idx*4, 4))[0]
    require(arm == site-39 and im.at(im.operand(arm+11, 3), len(label)) == label
            and im.at(site-2, 2) == bytes([0x6a, len(label)]), 'margin arm')
    # Use the cap path to identify the borrowed root by symbol, not size alone.
    cap, _ = follow(im, fs, 0x530ecd0)
    roots = [n for n in fs if 'Hip3DeployAction$GT$9serialize' in n and len(fs[n][1]) == 3447]
    symbol, = [n for n in roots
               if any(k == 'symbol' and v == cap
                      for _, (k, v) in fs[child(fs[n], 0x519b49f-root+1)][2])]
    incoming = dict(root=root, table=table, index=idx, label=label.decode(), path=[])
    for start, pc, dest in [(root, site, wrapper), (wrapper, entry_call, entry), (entry, call, addr)]:
        require(start <= pc and pc+5 <= im.ends[start] and im.at(pc, 1) == b'\xe8'
                and im.operand(pc, 1) == dest, 'margin call')
        incoming['path'].append(dict(start=start, fixed=fixed(im, start, fs[symbol]), call=pc, destination=dest))
        symbol = child(fs[symbol], pc-start+1)
    require('11collect_seq' in symbol, 'collector')
    obj, code, refs = fs[symbol]
    edges = []
    with obj.open('rb') as file:
        elf = ELFFile(file)
        syms = operands(elf, symbol)
        for (m, sym), (field, (k, v)), dest in zip(syms, refs, sequence, strict=True):
            off = m['offset']
            kind = 9 if dest in SLOTS else 4 if dest in CALLS else 2
            require(m == field == dict(offset=off, kind=kind, width=4, addend=-4)
                    and code[off:off+4] == bytes(4) and im.operand(addr, off) == dest, 'margin field')
            edge = dict(offset=off, destination=dest)
            edges.append(edge)
            if dest == LOC:
                edge.update(symbol=location(elf, sym, im, rel))
            elif dest in LITERALS:
                literal = LITERALS[dest]
                if sym['st_shndx'] == 'SHN_UNDEF':
                    data, = [shared[v] for path in obj.parent.glob('*.o')
                             if path.read_bytes()[:4] == b'\x7fELF'
                             for shared in [R.read_object(path)[1]] if v in shared]
                else:
                    data = k, v
                require(data == ('bytes', literal.hex()) and literal == im.at(dest, len(literal)), 'mode literal')
                edge.update(literal=literal.decode())
            else:
                if sym['st_info']['type'] == 'STT_SECTION':
                    require(elf.get_section(sym['st_shndx']).name == '.text.'+v, 'local function')
                else:
                    require(sym.name == v, 'external function')
                require(k == 'symbol', 'call symbol')
                edge.update(symbol=R.short(v))
                if dest in SLOTS:
                    suffix, target = SLOTS[dest]
                    require(v.endswith(suffix) and rel[dest] == target, 'relative slot')
                    edge.update(binding=target)
                else:
                    require(CALLS[dest] in v, 'call family')
                    if dest == 0x63f0a50:
                        require(im.at(dest, 2) == b'\xff\x25', 'PLT')
                        edge.update(slot=im.operand(dest, 2))
                    else:
                        b, r = fs[v][1:]
                        c = compare(b, im.body(dest), [m for m, _ in r]) if len(b) == len(im.body(dest)) else {}
                        edge.update(source_size=len(b), target_size=len(im.body(dest)),
                                    source_hash=digest(b), target_hash=digest(im.body(dest)))
                        if c.get('relocation_qualified'):
                            edge.update(same_build_fixed=c['non_relocation_bytes'])
    with R.NODE.open('rb') as fh:
        elf = ELFFile(fh)
        info, = [k for a, k, v in R.rows(elf.get_section_by_name('.rela.plt').data())
                 if a == edges[-1]['slot'] and v == 0]
        require(info & 0xffffffff == 7 and elf.get_section_by_name('.dynsym').get_symbol(info >> 32).name
                == '_Unwind_Resume', 'unwind binding')
    return symbol, incoming, edges


def measure(directory, im):
    cap_path(im)
    sec, = [s for s in im.sections if s['name'] == '.rela.dyn']
    rel = {a: v for a, k, v in R.rows(im.at(sec['address'], sec['size'])) if k == 8}
    require(rel[PANIC] == 0x1681da0 and im.at(im.operand(rel[PANIC], 10), 28) ==
            b'attempt to add with overflow', 'overflow helper')
    control = extract(directory/'word')
    before, _ = follow(im, control, 0x530ecd0)
    owned_before, _ = follow(im, control, 0x5309180)
    neg = control[before][1]
    require(owned_before != before and control[owned_before][1] == neg, 'owned plain word')
    require(len(neg) == 615, 'plain u64 control')
    fs = extract(directory/'optional')
    rows, blob, jobs, seen = [], b'', [], {}
    for a, (_, _, _, _, key, direct, buffered) in SITES.items():
        name, incoming = follow(im, fs, a)
        obj, code, refs = fs[name]
        masks = [m for m, _ in refs]
        c = compare(code, im.body(a), masks)
        require(c['relocation_qualified'] and len(code) == im.ends[a]-a, 'complete extent')
        with obj.open('rb') as fh:
            elf = ELFFile(fh)
            syms = operands(elf, name)
            require([m for m, _ in syms] == masks, 'whole symbol')
            where = location(elf, syms[-2][1], im, rel)
        edges = []
        for (m, (k, v)), dest in zip(refs, [key, VEC, direct, buffered, LOC, PANIC], strict=True):
            off = m['offset']
            kind = 2 if dest == LOC else 9 if dest == PANIC else 4
            require(m == dict(offset=off, kind=kind, width=4, addend=-4) and code[off:off+4] == bytes(4)
                    and im.operand(a, off) == dest, 'relocation')
            edge = dict(offset=off, destination=dest)
            edges.append(edge)
            if dest == LOC:
                require(k == 'data', 'location')
                edge.update(symbol=where)
                continue
            require(k == 'symbol' and seen.setdefault(dest, v) == v, 'shared symbol')
            edge.update(symbol=R.short(v))
            if dest == PANIC:
                require(v.endswith('panic_const_add_overflow'), 'panic kind')
                continue
            require(('write_str' if dest in (STR, VEC) else 'collect_seq') in v, 'call type')
            edge.update(source_size=len(fs[v][1]), target_size=len(im.body(dest)),
                        source_hash=digest(fs[v][1]), target_hash=digest(im.body(dest)))
            if dest in (direct, buffered):
                edge.update(same_build_fixed=fixed(im, dest, fs[v]))
            if dest != buffered:
                edge.update(separate_equal=witness(im, dest))
        require((refs[0][1] == refs[1][1]) == (key == VEC), 'key writer sharing')
        require((refs[2][1] == refs[3][1]) == (direct == buffered), 'collector sharing')
        rows.append(dict(start=a, end=im.ends[a], source_offset=len(blob), incoming=incoming,
                         symbol=R.short(name), source_body_sha256=digest(code), target_body_sha256=digest(im.body(a)),
                         relocations=masks, comparison=c, edges=edges))
        jobs.append((obj, name, a))
        blob += code
    for a in MARGIN:
        name, incoming, edges = margin_edges(im, fs, a, rel)
        obj, code, refs = fs[name]
        masks = [m for m, _ in refs]
        c = compare(code, im.body(a), masks)
        require(c['relocation_qualified'] and len(code) == im.ends[a]-a, 'margin extent')
        rows.append(dict(start=a, end=im.ends[a], source_offset=len(blob), incoming=incoming,
                         symbol=R.short(name), source_body_sha256=digest(code), target_body_sha256=digest(im.body(a)),
                         relocations=masks, comparison=c, edges=edges))
        jobs.append((obj, name, a))
        blob += code
    require(len({name for _, name, _ in jobs}) == len(rows), 'distinct instantiations')
    require(len({r['source_body_sha256'] for r in rows}) == 4, 'two equal-code entry pairs')
    require(len(set(seen.values())) == len(seen), 'helper alias')
    return dict(target_sha256=R.SHA, control=dict(size=len(neg), sha256=digest(neg)), records=rows), blob, jobs


def mutations(raw, code, row):
    def accepts(b):
        return len(b) == len(code) and compare(code, b, row['relocations'])['relocation_qualified'] and all(
            row['start']+e['offset']+4+struct.unpack_from('<i', b, e['offset'])[0] == e['destination']
            for e in row['edges'])
    require(accepts(raw) and not accepts(raw[:-1]) and not accepts(raw+b'\0'), 'bounds')
    for i in range(len(raw)):
        b = bytearray(raw)
        b[i] ^= 1
        require(not accepts(b), 'mutation')


def main():
    p = argparse.ArgumentParser()
    p.add_argument('build', type=Path, nargs=2)
    group = p.add_mutually_exclusive_group()
    group.add_argument('--record', action='store_true')
    group.add_argument('--register', action='store_true')
    args = p.parse_args()
    first, repeat = args.build
    require(__debug__ and first.resolve() != repeat.resolve(), 'builds')
    im = R.Image(R.NODE.read_bytes())
    print('Linux x86-64 node #115', R.SHA)
    doc, blob, jobs = measure(first, im)
    require(measure(repeat, im)[:2] == (doc, blob), 'repeat')
    print('Two builds agree. Plain u64 control', doc['control'])
    print('Six distinct object symbols, four distinct unlinked byte strings in each build.')
    for row, (obj, name, addr) in zip(doc['records'], jobs, strict=True):
        c = row['comparison']
        print(hex(addr), hex(row['end']), c['raw_equal_bytes'], 'raw', c['non_relocation_bytes'],
              'fixed', len(row['edges']), 'fields')
        for e in row['edges']:
            print(e['offset'], hex(e['destination']), e.get('literal') or e.get('symbol'),
                  e.get('source_size', ''), e.get('target_size', ''), end='')
            print(' same build' if 'same_build_fixed' in e else ' separate' if 'separate_equal' in e else ' differs' if 'source_size' in e else ' checked')
        frame.unwind(im, obj, name, addr)
        offset = row['source_offset']
        raw = im.body(addr)
        mutations(raw, blob[offset:offset+len(raw)], row)
    print('Rejected both extent changes per body and all', len(blob), 'XOR-1 mutations.')
    body, proof = HERE/'bodies.bin', HERE/'census.json'
    for path, data in [(body, blob), (proof, (json.dumps(doc, indent=2, sort_keys=True)+'\n').encode())]:
        if args.record:
            path.write_bytes(data)
        require(path.read_bytes() == data, path.name)
        print(path.name, digest(data))
    if args.record:
        return
    pins = {str(f.relative_to(ROOT)): digest(f.read_bytes()) for f in (body, proof)}
    evidence = str(proof.relative_to(ROOT))
    windows = []
    registry = load()
    for i, row in enumerate(doc['records']):
        a, b = row['start'], row['end']
        role = 'collector' if a in MARGIN else 'entry'
        method = 'collect_seq' if a in MARGIN else 'SerializeMap::serialize_entry'
        w = dict(id=f'node115-aw-hip3-map-{role}-{a:x}', component='action-wire', dependency='vendored-crates', target='node115',
                 start=a, end=b, label='Hip3DeployAction '+row['incoming']['label']+' MessagePack '+method,
                 target_body_sha256=row['target_body_sha256'],
                 source_kind='Rust 1.95.0 ThinLTO, rmp-serde 1.3.0 and rmp 0.8.14',
                 boundary_basis='Complete FDE and STT_FUNC, CFI and LSDA check',
                 evidence=evidence, source=dict(path=str(body.relative_to(ROOT)), encoding='binary',
                 offset=row['source_offset'], body_sha256=row['source_body_sha256']),
                 relocations=dict(path=evidence, pointer=['records', i, 'relocations']))
        hits = [r for r in registry['windows'] if r['target'] == 'node115' and r['start'] < b and r['end'] > a]
        require(hits == [w] or (args.register and not hits), 'occupied')
        windows.append(w)
    if args.register:
        upsert_windows(windows, shard='research/byte-windows/fp-action-wire.json', evidence=pins)
    else:
        require(pins.items() <= registry['evidence_sha256'].items(), 'pins')


if __name__ == '__main__':
    main()
