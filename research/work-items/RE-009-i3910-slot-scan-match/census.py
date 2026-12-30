"""RE-009 #3910. Compare the full slot scanner, including its two cleanup calls."""
import argparse
import json
from pathlib import Path
import runpy
import struct
import sys
from tempfile import TemporaryDirectory
from elftools.elf.elffile import ELFFile

ROOT = Path.cwd()
HERE = Path(__file__).resolve().parent
PACKETS = ROOT/'research/work-items'
sys.path.insert(0, str(PACKETS/'RE-009-i3910-slot-scan'))
import compare as scan
from check import SHA, one, prior, require, sha, word
from visitor import compare, function, read, rows
from compare import START, SIZE, dyn

WINDOW_PREFIX = 'node115-fp-storage-slot-scan-'
# Offsets refer to the start of the compiler's four-byte relocation field.
HELPERS = {0x50: 0x44e5db0, 0x247: 0x3d48180, 0x2c2: 0x43bbdb0,
           0x2ed: 0x46f4390, 0x3c7: 0x3d57b50, 0x3df: 0x3d55df0,
           0x3ee: 0x3d55e60, 0x40a: 0x46eccb0}


def location(obj, sym):
    tab = obj.get_section_by_name('.symtab')
    s = one(x for x in tab.get_symbol_by_name(sym) if isinstance(x['st_shndx'], int))
    sec = obj.get_section(s['st_shndx'])
    r = one(obj.get_section_by_name('.rela'+sec.name).iter_relocations())
    require(s['st_value'] == 0 and (r['r_offset'], r['r_info_type'], r['r_addend']) == (0, 1, 0),
            'Location ABS64')
    file = tab.get_symbol(r['r_info_sym'])
    path = obj.get_section(file['st_shndx']).data()[file['st_value']:].split(b'\0', 1)[0]
    require(path.endswith(b'rocksdb-0.21.0/src/db_iterator.rs') and
            sec.data() == struct.pack('<QQII', 0, len(path), 109, 51), 'source Location')
    va = 0x64938a8
    mode, ptr = dyn[va]
    require(mode == 'relative' and read(va, 24) == struct.pack('<QQII', 0, 64, 109, 51) and
            read(ptr, 64).endswith(b'z_vendor/rocksdb/src/db_iterator.rs'), 'target Location')
    return dict(target=hex(va), path_va=hex(ptr), suffix='src/db_iterator.rs',
                line=109, column=51, source_tail=sec.data()[16:].hex(), linked=read(va, 24).hex())


def helper(path, name, va, combined):
    w = scan.windows[va]
    size = w['end']-va
    pos = one(r['fde'] for r in rows if r['start'] == va)
    tf = read(pos, word(read(pos, 4), 0)+4)
    require(pos+8+word(tf, 8) == va and word(tf, 12) == size, 'helper FDE')
    with path.open('rb') as stream:
        obj = ELFFile(stream)
        sym = one(obj.get_section_by_name('.symtab').get_symbol_by_name(name))
        sec = obj.get_section(sym['st_shndx'])
        require(sym['st_info']['type'] == 'STT_FUNC' and sym['st_value'] == 0 and
                sym['st_size'] == sec.data_size, 'helper symbol')
        if va == 0x43bbdb0:
            require(sec.name == '.text.unlikely.'+name and sec.data_size == 38, 'growth control')
            rel = obj.get_section_by_name('.rela'+sec.name)
            syms = obj.get_section(rel['sh_link'])
            fields = {}
            for r in rel.iter_relocations():
                s = syms.get_symbol(r['r_info_sym'])
                fields[r['r_offset']] = [s.name or obj.get_section(s['st_shndx']).name,
                                          r['r_info_type'], r['r_addend']]
            require('grow_amortized' in fields[5][0] and 'handle_error' in fields[34][0],
                    'separate growth path')
            print(hex(va), 'growth mismatch', 38, 'vs', size)
            return dict(start=hex(va), target_size=size, raw=sec.data().hex(), fields=fields,
                        matched=False)
    raw, refs, fde, ls = function(path.parent, name)
    target = read(va, size)
    if va == 0x3d55e60 or (va == 0x3d48180 and not combined):
        require((len(raw), size) == ((429, 417) if va == 0x3d48180 else (241, 94)),
                'negative helper')
        print(hex(va), 'extent mismatch', len(raw), 'vs', size)
        matched = False
    else:
        pad = 4 if va == 0x3d57b50 else 0
        skip = 17+tf[16]
        require(len(raw) == size and fde[12:17] == tf[12:17] and fde[skip:] == tf[skip:]+bytes(pad)
                and tf[16] == (4 if ls else 0), 'helper frame')
        if ls:
            require(read(pos+17+word(tf, 17), len(ls)) == ls, 'helper LSDA')
        mask, destinations = set(), {}
        for off, (symbol, kind, add) in refs.items():
            require(kind in (2, 4, 9) and 0 <= off <= size-4 and raw[off:off+4] == bytes(4),
                    'helper field')
            mask.update(range(off, off+4))
            dest = va+off+word(target, off)-add
            require(destinations.setdefault(symbol, dest) == dest, 'helper destination')
            if kind == 9:
                require(dest in dyn, 'helper GOT')
        require(len(mask) == 4*len(refs) and all(x == target[i] for i, x in enumerate(raw)
                                                 if i not in mask), 'helper mismatch')
        print(hex(va), 'same build', size, 'unmasked', size-len(mask), 'CFI pad', pad)
        matched = True
    return dict(start=hex(va), target_size=size, raw=raw.hex(), fields=refs, fde=fde.hex(),
                lsda=ls.hex(), matched=matched)


def inspect_build(folder, refs):
    # Only consider the final Cargo invocation, not the dependency warm-up.
    prefix = one(folder.glob('*.rcgu.o')).name.split('.')[0]
    combined = folder.name == 'combined'
    deps = (folder.parent if combined else folder)/'target/release/deps'
    requested = {refs[i][0].removeprefix('.text.'):va for i, va in HELPERS.items()}
    diagnostic = refs[0x3a7][0]
    paths, locations = {}, []
    for path in deps.glob(prefix+'.*.rcgu.o'):
        contents = path.read_bytes()
        if not any(n.encode() in contents for n in [*requested, diagnostic]):
            continue
        with path.open('rb') as stream:
            obj = ELFFile(stream)
            for sym in obj.get_section_by_name('.symtab').iter_symbols():
                if not isinstance(sym['st_shndx'], int):
                    continue
                if sym.name == diagnostic:
                    locations.append(location(obj, diagnostic))
                if sym.name in requested:
                    require(sym.name not in paths, 'duplicate helper')
                    paths[sym.name] = path
    # The ELF reader expects a directory containing only final native objects.
    with TemporaryDirectory(dir=ROOT/'work') as tmp:
        for path in set(paths.values()):
            (Path(tmp)/path.name).symlink_to(path.resolve())
        return one(locations), [helper(Path(tmp)/paths[n].name, n, va, combined)
                                for n, va in requested.items()]


def check(folder):
    scan.windows = {}
    for w in prior.load_registry(ROOT)['windows']:
        if w['target'] != 'node115':
            continue
        if w['start'] < START+SIZE and START < w['end']:
            require(w['id'] == WINDOW_PREFIX+format(START, 'x'), 'overlap')
        scan.windows[w['start']] = w
    name, _ = one(scan.batch.find(folder, START))
    refs, linked, raw = compare(folder, name, START, SIZE)
    _, _, fde, ls = function(folder, name)
    require(len(ls) == 72, 'LSDA extent')
    check_cie = runpy.run_path(str(PACKETS/'RE-009-i3910-archive-cleanup/census.py'))['check_cie']
    cie = check_cie(one(folder.glob('*.rcgu.o')), name, scan.a, dyn)
    fields, changes, branches = scan.instructions(raw, refs)
    require(not changes and len(fields) == 30 and branches == 20, 'call form or branches')
    relocs, peers, bindings = [], {}, {}
    for field in fields:
        off = field['offset']
        symbol, kind, add = refs[off]
        dest = int(field['dest'], 16)
        require(bindings.setdefault(symbol, dest) == dest, 'ambiguous symbol')
        child = dyn[dest][1] if kind == 9 else dest
        if off in HELPERS:
            require(child == HELPERS[off], 'helper address')
        if kind == 2:
            require(off == 0x3a7 and dest == 0x64938a8, 'Location binding')
        elif child == 'bcmp':
            require(symbol == child and kind == 9, 'bcmp')
        elif child == scan.resume:
            require(symbol == '_Unwind_Resume' and kind == 4, 'resume')
        else:
            w = scan.windows[child]
            require(sha(read(child, w['end']-child)) == w['target_body_sha256'], 'peer hash')
            peers[hex(child)] = [w['id'], w['target_body_sha256']]
        relocs.append(dict(offset=off, width=4, type=kind, addend=add, symbol=field['symbol'],
                           target_va=field['dest'], child=field['child']))
    loc, helpers = inspect_build(folder, refs)
    bad = bytearray(linked)
    mask = {i+j for i in refs for j in range(4)}

    def accepts(body):
        return (len(body) == SIZE and all(b == raw[i] for i, b in enumerate(body) if i not in mask)
                and all(START+i+word(body, i)-add == bindings[s] for i, (s, _, add) in refs.items()))

    require(accepts(linked) and not accepts(linked[:-1]) and not accepts(read(START+1, SIZE)), 'bounds')
    for i in range(SIZE):
        bad[i] ^= 1
        require(not accepts(bad), 'mutation')
        bad[i] ^= 1
    diff = [i for i, b in enumerate(raw) if b != linked[i]]
    require(len(diff) == 107 and len(mask) == 120, 'counts')
    print('0x3c27d33 -> 0x3d4a1f0', len(peers), 'peers, 1097 mutations rejected')
    return raw, dict(start=START, end=START+SIZE, symbol=name, source_offset=0,
                     source_body_sha256=sha(raw), target_sha256=sha(linked), differences=diff,
                     raw_equal=SIZE-len(diff), unmasked=SIZE-len(mask), relocations=relocs,
                     caller=scan.caller.hex(), peers=peers, fde=hex(scan.a), compiler_fde=fde.hex(),
                     cie=cie, compiler_lsda=ls.hex(), lsda_va=hex(scan.lsda), location=loc,
                     same_build=helpers)


def build_delta(records, bodies_sha, census_sha):
    prefix = HERE.relative_to(ROOT).as_posix()
    b, c = prefix+'/bodies.bin', prefix+'/census.json'
    windows = []
    for k, r in enumerate(records):
        start = r['start']
        label = 'Slot table prefix scan with terminal iterator status'
        windows.append(dict(
            id=WINDOW_PREFIX+format(start, 'x'), component='storage', target='node115',
            start=start, end=r['end'], label=label, target_body_sha256=r['target_sha256'],
            evidence=c, source_kind='first-party clean-room rebuild',
            boundary_basis='ELF FDE, Rust STT_FUNC, LtHash call, CFI and LSDA',
            source=dict(path=b, encoding='binary', offset=r['source_offset'],
                        length=r['end']-start, body_sha256=r['source_body_sha256']),
            relocations=dict(path=c, pointer=['records', k, 'relocations'])))
    return dict(windows=windows, evidence_sha256={b: bodies_sha, c: census_sha})


def register_storage():
    from register_census_delta import register
    index = ROOT/"research/byte-windows.json"
    shard = ROOT/"research/byte-windows/fp-storage.json"
    old = index.read_bytes()
    require(shard.relative_to(ROOT).as_posix() in json.loads(old)["shards"], "storage shard")
    register(HERE)
    doc, storage = json.loads(index.read_bytes()), json.loads(shard.read_bytes())
    new = [w for w in doc["windows"] if w["id"].startswith(WINDOW_PREFIX)]
    require(len(new) == 1, "registered rows")
    storage["windows"].extend(new)
    doc["windows"] = [w for w in doc["windows"] if w not in new]
    shard.write_text(json.dumps(storage, separators=(",", ":"))+"\n", encoding="utf-8")
    fmt = dict(indent=2) if old.startswith(b"{\n") else dict(separators=(",", ":"))
    index.write_text(json.dumps(doc, ensure_ascii=False, **fmt)+"\n", encoding="utf-8")


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('tree', type=Path)
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--register', action='store_true')
    args = parser.parse_args()
    print('RE-009 #3910 Linux x86-64 node #115', SHA)
    blob, record = check(args.tree)
    folder = args.tree/'combined'
    name, _ = one(scan.batch.find(folder, START))
    edges, _, second = compare(folder, name, START, SIZE)
    pairs, changes, _ = scan.instructions(second, edges)
    require(second == blob and not changes, 'combined scan')
    loc, children = inspect_build(folder, edges)
    require(loc == record['location'], 'combined diagnostic')
    decoder = edges[0x247][0].removeprefix('.text.')
    fields, _, body = compare(folder, decoder, 0x3d48180, 417)
    require(len(fields) == 15 and body.hex() == children[1]['raw'], 'combined decoder')
    record['combined'] = dict(symbol=name, fields=pairs, children=children)
    report = dict(target_sha256=SHA, records=[record])
    for name, content in [('bodies.bin', blob), ('census.json', (json.dumps(report, indent=2)+'\n').encode())]:
        if args.write:
            (HERE/name).write_bytes(content)
        require((HERE/name).read_bytes() == content, name)
    if args.register:
        register_storage()
