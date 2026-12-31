"""RE-005 #3912. MessagePack vote map collectors."""
import argparse
import json
import runpy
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


hip = runpy.run_path(str(BASE/'RE-005-i3912-hip3-map-entries/census.py'))
extract, fixed, child = (hip[k] for k in ('extract', 'fixed', 'child'))
LOC, PANIC, SLOTS, location = (hip[k] for k in ('LOC', 'PANIC', 'SLOTS', 'location'))
CALLS = dict(hip['CALLS'])
CALLS.update({0x5136930: '4next', 0x5315850: '9serialize', 0x5322700: '17serialize_element'})
ROOT_VA = 0x53b7790
CASES = {
    0x52ad1e0: (71, b'xx', 0x53b8043, 0x51230b0, 0x512315a, 0x5307870, 0x5307a1e),
    0x529dbc0: (102, b'iii', 0x53b7da0, 0x5123800, 0x51238aa, 0x5308490, 0x5308654),
    0x52a65d0: (100, b'ggg', 0x53ba222, 0x512bab0, 0x512bb5a, 0x530c330, 0x530c4f4),
}


def follow(im, fs, addr):
    idx, label, site, wrapper, entry_call, entry, call = CASES[addr]
    root = ROOT_VA
    table = im.operand(root, 40)
    offsets = [table+x-root for x in struct.unpack('<114i', im.at(table, 456))]
    arm = root+offsets[idx]
    require(table == 0x923044 and arm == site-39 and im.at(arm, 4) == bytes.fromhex('4983c608')
            and im.at(site-2, 2) == bytes([0x6a, len(label)]), 'vote dispatch')
    # The owned Vec root has the same size but a different tagged writer.
    symbol, = [n for n in fs if 'VoteGlobalAction$GT$9serialize' in n and len(fs[n][1]) == 12641
               and len(fs[child(fs[n], site-root+1)][1]) == 494]
    fields = {m['offset']: v for m, v in fs[symbol][2]}
    require(fields[40] == ('table', offsets), 'all 114 arms')
    for off, text in [(arm-root+7, b'VoteGlobalAction'), (arm-root+14, label)]:
        require(fields[off] == ('bytes', text.hex()) and im.at(im.operand(root, off), len(text)) == text,
                'vote literal')
    incoming = dict(root=root, table=table, index=idx, label=label.decode(), path=[])
    for start, pc, dest in [(root, site, wrapper), (wrapper, entry_call, entry), (entry, call, addr)]:
        require(start <= pc and pc+5 <= im.ends[start] and im.at(pc, 1) == b'\xe8'
                and im.operand(pc, 1) == dest, 'caller')
        incoming['path'].append(dict(start=start, fixed=fixed(im, start, fs[symbol]), call=pc, destination=dest))
        symbol = child(fs[symbol], pc-start+1)
    require('11collect_seq' in symbol, 'collector')
    return symbol, incoming


def separate(im, dest, symbol):
    """Recheck the other four direct destinations without adding windows."""
    if dest == 0x5322700:
        p = BASE/'RE-010-alt-action-serializers'
        report = json.loads((p/'comparison.json').read_bytes())
        row, = [r for r in report['records'] if r['start'] == dest]
        off = row['source_offset']
        raw = im.body(dest)
        data = (p/'bodies.bin').read_bytes()[off:off+len(raw)]
        require(report['target_sha256'] == R.SHA and row['symbol'] == symbol
                and row['end'] == im.ends[dest] and digest(data) == row['source_body_sha256'],
                'tuple value source')
        c = compare(data, raw, row['relocations'])
        require(c['relocation_qualified'], 'tuple value')
        targets = [im.operand(dest, m['offset']) for m in row['relocations']]
        require(targets == [0x57ceba0, 0x57d00b0, 0x64df4a0, 0x57d0b20, 0x5963650, 0x5963a10]
                and 'Marker5to_u8' in row['refers'][3][1], 'tuple value edges')
        return c['non_relocation_bytes']
    p = BASE/('RE-002-node115-wave20-mono-link' if dest == 0x5136930 else 'RE-002-node115-rmp-encode-link')
    report = json.loads((p/'linked-comparison.json').read_bytes())
    row, = [r for r in report['records'] if r['id'].endswith(f'-{dest:x}')]
    off = row['offset']
    data = (p/'linked-code.bin').read_bytes()[off:off+row['length']]
    require(report['target_sha256'] == R.SHA and R.short(row.get('symbol') or row['source_symbol']) == symbol
            and data == im.body(dest) and digest(data) == row['sha256'], 'separate placed helper')
    return len(data)


def inspect(im, fs, addr, rel):
    symbol, incoming = follow(im, fs, addr)
    sequence = [0x57ceba0, 0x64df480, 0x5136930, 0x5315850, 0x57d00b0, 0x5322700, 0x5324f50,
                0x64df4a0, 0x5963650, 0x5963650, 0x5963a10, 0x5963a10, 0x5306e90, 0x64df4a0,
                LOC, PANIC, 0x64df498, 0x63f0a50, 0x64df4a0, 0x64df4a0, 0x63f0a50]
    require(im.at(0x52ad451, 4) == im.at(0x52ad4e2, 4) == bytes.fromhex('c6043092')
            and im.at(0x53227de, 7) == bytes.fromhex('80cac20fb6fae8')
            and im.operand(0x53227e4, 1) == 0x57d0b20, 'pair and boolean markers')
    obj, code, refs = fs[symbol]
    edges = []
    with obj.open('rb') as file:
        elf = ELFFile(file)
        syms = operands(elf, symbol)
        for (m, sym), (field, (k, v)), dest in zip(syms, refs, sequence, strict=True):
            off = m['offset']
            kind = 9 if dest in SLOTS else 4 if dest in CALLS else 2
            require(m == field == dict(offset=off, kind=kind, width=4, addend=-4)
                    and code[off:off+4] == bytes(4) and im.operand(addr, off) == dest, 'collector field')
            edge = dict(offset=off, destination=dest)
            edges.append(edge)
            if dest == LOC:
                edge.update(symbol=location(elf, sym, im, rel))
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
                        else:
                            edge.update(separate_equal=separate(im, dest, R.short(v)))
    require(len({e['slot'] for e in edges if 'slot' in e}) == 1, 'same unwind slot')
    with R.NODE.open('rb') as fh:
        elf = ELFFile(fh)
        info, = [k for a, k, v in R.rows(elf.get_section_by_name('.rela.plt').data())
                 if a == edges[-1]['slot'] and v == 0]
        require(info & 0xffffffff == 7 and elf.get_section_by_name('.dynsym').get_symbol(info >> 32).name
                == '_Unwind_Resume', 'unwind binding')
    return symbol, incoming, edges


def measure(directory, im):
    sec, = [s for s in im.sections if s['name'] == '.rela.dyn']
    rel = {a: v for a, k, v in R.rows(im.at(sec['address'], sec['size'])) if k == 8}
    require(rel[PANIC] == 0x1681da0 and im.at(im.operand(rel[PANIC], 10), 28) ==
            b'attempt to add with overflow', 'overflow helper')
    control = extract(directory/'control')
    fs = extract(directory/'retained')
    trials = {}
    for addr in CASES:
        negative, _ = follow(im, control, addr)
        candidate, _ = follow(im, fs, addr)
        trial = {}
        for mode, data in [('control', control[negative][1]), ('retained', fs[candidate][1])]:
            trial[mode] = dict(size=len(data), sha256=digest(data))
        trials[hex(addr)] = trial
    require(trials['0x52ad1e0']['control']['size'] == 1551, 'ABI control')
    rows, blob, jobs = [], b'', []
    for a in [0x52ad1e0]:
        name, incoming, edges = inspect(im, fs, a, rel)
        obj, code, refs = fs[name]
        masks = [m for m, _ in refs]
        c = compare(code, im.body(a), masks)
        require(c['relocation_qualified'] and len(code) == im.ends[a]-a, 'collector extent')
        rows.append(dict(start=a, end=im.ends[a], source_offset=len(blob), incoming=incoming,
                         symbol=R.short(name), source_body_sha256=digest(code), target_body_sha256=digest(im.body(a)),
                         relocations=masks, comparison=c, edges=edges))
        jobs.append((obj, name, a))
        blob += code
    return dict(target_sha256=R.SHA, trials=trials, records=rows), blob, jobs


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
    second, code, other = measure(repeat, im)
    require((second, code) == (doc, blob), 'repeat')
    for obj, name, addr in other:
        frame.unwind(im, obj, name, addr)
    print('Two builds agree.')
    for addr, trial in doc['trials'].items():
        print(addr, trial)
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
        w = dict(id=f'node115-aw-vote-map-collector-{a:x}', component='action-wire', dependency='vendored-crates', target='node115',
                 start=a, end=b, label='VoteGlobalAction '+row['incoming']['label']+' MessagePack collect_seq',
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
