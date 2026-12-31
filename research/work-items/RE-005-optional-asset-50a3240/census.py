"""RE-005 #3912. Identify the second field of the tagged VoteGlobalAction B arm."""
import argparse
import json
from pathlib import Path
import runpy
import tempfile

from elftools.elf.elffile import ELFFile

ROOT = Path.cwd()
HERE = Path(__file__).resolve().parent
REL = 'research/work-items/RE-005-optional-asset-50a3240'
WINDOW_PREFIX = 'node115-aw-optional-asset-50a3240'
B = runpy.run_path('research/work-items/RE-005-buffered-fields-50b22c0/census.py')
N, R = B['N'], B['R']
from byte_progress import compare, digest, load_registry, require
from byte_windows_io import replace_windows
import register_census_delta

OPTION, JSON, RMP = 0x50a3240, 0x50a9b20, 0x50a9a30
ASSET, GROW = 0x91bfe2, 0x64e5f90
DROP, RESUME, PANIC = B['DROP'], B['RESUME'], B['PANIC']
TUPLE = [OPTION, GROW, DROP, RESUME, PANIC]
FIELDS = {OPTION: [0x64df480, ASSET, 0x64df480, 0x64df490, 0x64df490, DROP, PANIC, DROP, RESUME, PANIC],
          JSON: TUPLE, RMP: TUPLE}
CALLS = {JSON: [(0x53affb0, 0x53b20ed, 0x53b216d), (0x53bf840, 0x53c197d, 0x53c19fd)],
         RMP: [(0x53b7790, 0x53b9af5, 0x53b9ba7), (0x53ba900, 0x53bcc65, 0x53bcd17)]}


def literal(path, ref):
    """Resolve the anonymous newtype literal even when ThinLTO emits it in another unit."""
    kind, name = ref
    if kind == 'bytes':
        return bytes.fromhex(name)
    assert kind == 'symbol'
    values = []
    for obj in path.parent.glob('alt_action_harness-*.o'):
        with obj.open('rb') as stream:
            if stream.read(4) != b'\x7fELF':
                continue
            stream.seek(0)
            elf = ELFFile(stream)
            for sym in elf.get_section_by_name('.symtab').get_symbol_by_name(name) or []:
                idx = sym['st_shndx']
                if isinstance(idx, int):
                    off, length = sym['st_value'], sym['st_size']
                    values.append(elf.get_section(idx).data()[off:off+length])
    value, = values
    return value


def calls(im, va):
    import capstone as c
    md = c.Cs(c.CS_ARCH_X86, c.CS_MODE_64)
    out = []
    for start, tag, site in CALLS[va]:
        ops = list(md.disasm_lite(im.body(start), start))
        assert ops[-1][0]+ops[-1][1] == im.ends[start]
        assert tag in {a for a, _, _, _ in ops}
        assert im.at(tag, 3) == b'\x4c\x8d\x0d' and im.operand(tag, 3) == 0x9249f2
        assert im.at(0x9249f2, 1) == b'B'
        targets = [(a, arg) for a, _, op, arg in ops if tag < a <= site and op == 'call']
        assert len(targets) == 3 and targets[-1] == (site, hex(va))
        assert im.operand(site, 1) == va and im.at(site, 1) == b'\xe8'
        assert ('add', 'rsi, 8' if va == JSON else 'r14, 8') in [
            op[2:] for op in ops if targets[1][0] < op[0] < site]
        out.append(dict(start=start, end=im.ends[start], tag=tag, calls=targets,
                        body=im.at(tag, site+5-tag).hex()))
    return out


def collect(root, im, rel, frames):
    fs = B['extract'](root)
    name, = [n for n in fs if 'core..option..Option' in n and '9serialize' in n]
    path, code, refs = fs[name]
    key = literal(path, refs[1][1])
    assert key == b'AssetWire' and len(code) == 250
    refs = list(refs)
    refs[1] = refs[1][0], ('bytes', key.hex())
    fs[name] = path, code, refs
    links = {OPTION: name}
    for va in (JSON, RMP):
        links[va], = [n for n, (_, body, f) in fs.items()
                      if 'SerializeTupleVariantAsMapValue' in n and 'serialize_field' in n
                      and len(body) == len(im.body(va)) and f[0][1] == ('symbol', name)]
    records, data = [], bytearray()
    for va in FIELDS:
        symbol = links[va]
        path, body, _ = fs[symbol]
        row = B['measure'](im, rel, fs, va, symbol, links)
        row['source_offset'] = len(data)
        data.extend(body)
        if va != OPTION:
            row['parents'] = calls(im, va)
            assert row['edges'][0]['qualified']
        if frames:
            print(hex(va), hex(im.ends[va]), len(body), row['comparison']['raw_equal_bytes'], 'raw',
                  row['comparison']['non_relocation_bytes'], 'fixed', len(row['edges']), 'fields')
            for parent in row.get('parents', []):
                print(hex(parent['start']), hex(parent['tag']), parent['calls'])
            B['mutations'](im, row, body)
            B['unwind'](im, path, symbol, va)
        records.append(row)
    return records, bytes(data)


READ, PARENT, CHILD = 0x4d45240, 0x48a78c0, 0x479b490
ERROR, MESSAGE = 0x6497718, 0x90e37c


def constant(path, ref, pointer=False):
    kind, name = ref
    assert kind == 'symbol'
    values = []
    for obj in path.parent.glob('alt_state_decode_bin-*.o'):
        if name.encode() not in obj.read_bytes():
            continue
        with obj.open('rb') as stream:
            elf = ELFFile(stream)
            syms = elf.get_section_by_name('.symtab')
            for sym in syms.get_symbol_by_name(name) or []:
                if not isinstance(sym['st_shndx'], int):
                    continue
                sec = elf.get_section(sym['st_shndx'])
                off = sym['st_value']
                value = sec.data()[off:off+sym['st_size']]
                if pointer:
                    r, = elf.get_section_by_name('.rela'+sec.name).iter_relocations()
                    assert (r['r_offset'], r['r_info_type'], r['r_addend']) == (off, 1, 0)
                    text = syms.get_symbol(r['r_info_sym'])
                    msg = elf.get_section(text['st_shndx']).data()
                    value = value, msg[text['st_value']:text['st_value']+27]
                values.append(value)
    value, = values
    return value


def reader(root, im, rel, offset, frames=False, control=False):
    import struct
    fs = {}
    for path in (root/'build/release/deps').glob('alt_state_decode_bin-*.o'):
        with path.open('rb') as stream:
            if stream.read(4) != b'\x7fELF':
                continue
        for name, code, refs in R.read_object(path)[0]:
            fs[name] = path, code, refs
    parent, = [s for s, (_, b, _) in fs.items()
               if '16VoteGlobalAction' in s and '9any_inner' in s and len(b) == 3207]
    _, caller, fields = fs[parent]
    site = 0x48a7d7a
    (kind, name), = [v for m, v in fields if m['offset'] == site+1-PARENT and m['kind'] == 4]
    assert kind == 'symbol' and im.at(site, 1) == b'\xe8' and im.operand(site, 1) == READ
    assert all(s in name for s in ('6option6Option', '11Deserialize11deserialize', '13ReadRefReader'))
    assert compare(caller, im.body(PARENT), [m for m, _ in fields])['relocation_qualified']
    path, code, refs = fs[name]
    masks = [m for m, _ in refs]
    with path.open('rb') as stream:
        assert masks == [m for m, _ in N['operands'](ELFFile(stream), name)]
    assert masks == [dict(offset=i, width=4, kind=k, addend=-4) for i, k in [(70, 2), (156, 2), (169, 4)]]
    assert len(code) == len(im.body(READ)) == 230
    stats = compare(code, im.body(READ), masks)
    key = constant(path, refs[1][1])
    if control:
        assert '11Unvalidatedm' in name and key == b'Unvalidated'
        assert not stats['relocation_qualified']
        diffs = [(i, a, b) for i, (a, b) in enumerate(zip(code, im.body(READ)))
                 if a != b and not any(m['offset'] <= i < m['offset']+4 for m in masks)]
        print('Reader control', len(code), digest(code), key, 'fixed differences', diffs)
        assert diffs == [(164, 11, 9)]
        return
    assert '9AssetWire' in name and stats['relocation_qualified']
    assert key == im.at(ASSET, 9) == b'AssetWire'
    record, msg = constant(path, refs[0][1], pointer=True)
    assert record == im.at(ERROR, 24) == struct.pack('<QQQ', 0, 27, 37)
    assert rel[ERROR] == MESSAGE and msg == im.at(MESSAGE, 27) == b'failed to fill whole buffer'
    kind, helper = refs[2][1]
    assert kind == 'symbol' and '26deserialize_newtype_struct' in helper and '9AssetWire' in helper
    _, body, fields = fs[helper]
    assert len(body) == len(im.body(CHILD)) == 768
    assert compare(body, im.body(CHILD), [m for m, _ in fields])['relocation_qualified']
    B['FIELDS'][READ] = [ERROR, ASSET, CHILD]
    edges = [dict(offset=70, destination=ERROR, data=record.hex(), pointee=MESSAGE, literal=msg.decode()),
             dict(offset=156, destination=ASSET, literal=key.decode()),
             dict(offset=169, destination=CHILD, symbol=helper, local_sha256=digest(body))]
    row = dict(start=READ, end=im.ends[READ], symbol=name, source_offset=offset,
               source_body_sha256=digest(code), target_body_sha256=digest(im.body(READ)),
               comparison=stats, relocations=masks, edges=edges,
               caller=dict(start=PARENT, site=site, symbol=parent, local_sha256=digest(caller)))
    if frames:
        print(hex(READ), hex(im.ends[READ]), len(code), stats['raw_equal_bytes'], 'raw',
              stats['non_relocation_bytes'], 'fixed', len(edges), 'fields')
        print(hex(site), 'caller', len(caller), 'newtype', hex(CHILD), len(body), 'qualified')
        B['mutations'](im, row, code)
        B['unwind'](im, path, name, READ)
    return row, code


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('first', type=Path)
    parser.add_argument('repeat', type=Path)
    parser.add_argument('control', type=Path)
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--register', action='store_true')
    args = parser.parse_args()
    require(__debug__, 'assertions required')
    im, rel = R.Image(R.NODE.read_bytes()), N['dynamic']()
    print('RE-005 #3912 Linux x86-64 node #115', R.SHA)
    assert len({p.resolve() for p in [args.first, args.repeat, args.control]}) == 3
    B['FIELDS'].update(FIELDS)
    B['NAMES'][ASSET] = 'AssetWire'
    B['SLOTS'][GROW] = ('grow_one', 0x43bbb80)
    B['DIRECT'][OPTION] = 'core..option..Option'
    rows, data = collect(args.first, im, rel, True)
    assert (rows, data) == collect(args.repeat, im, rel, False)
    print('Two builds agree. Per-byte and both extent mutations rejected for each function.')
    fs = B['extract'](args.control)
    (_, code, refs), = [v for n, v in fs.items() if 'core..option..Option' in n and '9serialize' in n]
    some = refs[0][1][1]
    path, child, fields = fs[some]
    assert len(code) == 30 and 'serialize_some' in some and len(child) == 231
    assert literal(path, fields[1][1]) == b'Unvalidated'
    print('Unvalidated<u32> control', len(code), digest(code), 'Some', len(child), digest(child))
    read, body = reader(Path('work/oread80'), im, rel, len(data), frames=True)
    assert (read, body) == reader(Path('work/oread80rep'), im, rel, len(data))
    reader(Path('work/oread80ctrl'), im, rel, len(data), control=True)
    data += body
    doc = dict(target_sha256=R.SHA, records=[rows[0], read], parents=rows[1:])
    for filename, content in [('bodies.bin', data), ('census.json', (json.dumps(doc, indent=2, sort_keys=True)+'\n').encode())]:
        if args.write:
            (HERE/filename).write_bytes(content)
        assert (HERE/filename).read_bytes() == content
        print(filename, digest(content))
    if args.register:
        register(doc['records'])


def build_delta(records, bodies_sha, census_sha):
    source, proof = REL+'/bodies.bin', REL+'/census.json'
    require([(r['start'], r['end']) for r in records] ==
            [(OPTION, OPTION+250), (READ, READ+230)], 'scope')
    windows = []
    for i, row in enumerate(records):
        label = 'VoteGlobalAction B second field, Option<AssetWire> '
        windows.append(dict(
            id=WINDOW_PREFIX+('-reader' if i else '-writer'), component='action-wire', target='node115',
            start=row['start'], end=row['end'], dependency='vendored-crates',
            target_body_sha256=row['target_body_sha256'],
            label=label+('from MessagePack' if i else 'into Content'),
            boundary_basis='Complete FDE and STT_FUNC with matching direct caller',
            source_kind='serde_core 1.0.229 and independent Rust projection',
            source=dict(path=source, encoding='binary', offset=row['source_offset'],
                        length=row['end']-row['start'], body_sha256=row['source_body_sha256']),
            evidence=proof, relocations=dict(path=proof, pointer=['records', i, 'relocations'])))
    return dict(windows=windows, evidence_sha256={source: bodies_sha, proof: census_sha})


def register(rows):
    # Run the repository registrar once, then route its output to the owning shard.
    require(HERE == ROOT/REL, 'packet path')
    for w in load_registry(ROOT)['windows']:
        if w['target'] == 'node115' and not w['id'].startswith(WINDOW_PREFIX):
            for row in rows:
                require(w['end'] <= row['start'] or w['start'] >= row['end'], w['id'])
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as tmp:
        scratch = Path(tmp)
        folder = scratch/REL
        folder.mkdir(parents=True)
        for name in ('census.py', 'census.json', 'bodies.bin'):
            (folder/name).symlink_to(HERE/name)
        index = scratch/'research/byte-windows.json'
        index.write_text(json.dumps(dict(windows=[], evidence_sha256={}), sort_keys=True))
        previous = register_census_delta.ROOT
        try:
            register_census_delta.ROOT = scratch
            register_census_delta.register(folder)
        finally:
            register_census_delta.ROOT = previous
        result = json.loads(index.read_bytes())
    for component, shard in [('action-wire', 'fp-action-wire')]:
        path = ROOT/'research/byte-windows'/(shard+'.json')
        doc = json.loads(path.read_bytes())
        doc['windows'] = [w for w in doc['windows'] if not w['id'].startswith(WINDOW_PREFIX)]
        doc['windows'].extend(w for w in result['windows'] if w['component'] == component)
        path.write_text(json.dumps(doc, separators=(',', ':'), ensure_ascii=False, sort_keys=True)+'\n')
    pins = json.loads((ROOT/'research/byte-windows.json').read_bytes())['evidence_sha256']
    replace_windows(ROOT, {}, {**pins, **result['evidence_sha256']})


if __name__ == '__main__':
    main()
