"""RE-009 #3910. Relocation-qualified scan, with separate checks on linked operands."""
import argparse
import json
import runpy
import struct
import sys
from pathlib import Path

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = Path.cwd()
PACKETS = ROOT / 'research/work-items'
sys.path.insert(0, str(PACKETS / 'RE-009-i3910-archive-tx-placement'))
from check import SHA, addresses, one, require, sha, word
from visitor import compare, data, function, read, rows, secs

WINDOW_PREFIX = 'node115-fp-storage-home-scan-'
SCAN, FIRST, SECOND = 0x4468e30, 0x25d3f20, 0x59ffa30
CALLERS = {
    SCAN: (0x38c42bb, 0x38c5217, 0x38c5908, 0x3915d6d, 0x4468c51),
    FIRST: (0x2add106, 0x2cc15de),
    SECOND: (0x5646a27,),
}
TEMPLATES = {
    0x434739: b'\xc0\x0b/checkpoint\0',
    0x433a07: b'$checkpoint outer dir does not exist \xc0\0',
    0x43b857: b'\xc0\0',
    0x44bb44: b'\xc0\x14/CHECKPOINT_COMPLETE\0',
    0x436987: b'+unable to load any current checkpoint from \xc0\x01 \xc0\0',
    0x435937: b'\x18no checkpoints to load: \xc0\0',
}


def definition(objects, part):
    for path in sorted(objects.glob('*.rcgu.o')):
        with path.open('rb') as f:
            elf = ELFFile(f)
            for sym in elf.get_section_by_name('.symtab').iter_symbols():
                if part in sym.name and sym['st_info']['type'] == 'STT_FUNC' and sym['st_size']:
                    require(sym['st_value'] == 0, 'symbol offset')
                    yield path, sym.name, sym['st_size']


def templates(path, name, fields):
    seen = set()
    with path.open('rb') as stream:
        elf = ELFFile(stream)
        rels = elf.get_section_by_name('.rela.text.' + name)
        symbols = elf.get_section(rels['sh_link'])
        for rel in rels.iter_relocations():
            dest = fields[rel['r_offset']]
            if dest not in TEMPLATES:
                continue
            sym = symbols.get_symbol(rel['r_info_sym'])
            raw = elf.get_section(sym['st_shndx']).data()
            pos = sym['st_value']
            text = TEMPLATES[dest]
            require(raw[pos:pos+len(text)] == text == read(dest, len(text)), 'format string')
            seen.add(dest)
    require(seen == set(TEMPLATES), 'missing template')
    print('format templates', len(seen), 'bytes', sum(map(len, TEMPLATES.values())))


def location(dyn, a, suffix, line, col):
    _, n, l, c = struct.unpack('<QQII', read(a, 24))
    text = read(dyn[a][1], n)
    require(text.endswith(suffix) and (l, c) == (line, col), 'Location')
    print(hex(a), text.decode(), l, c)


def check(objects, start):
    inline = start != SCAN
    n = 3467 if inline else 2960
    part = '15checkpoint_scan5exact17h' if inline else '15checkpoint_scan4scan17h'
    path, name, size = one(definition(objects, part))
    require(size == n, 'Rust symbol extent')
    refs, target, body = compare(objects, name, start, n)
    _, _, fde, lsda = function(objects, name)
    pos = one(r['fde'] for r in rows if r['start'] == start)
    dyn, resume = addresses(data, secs)
    check_cie = runpy.run_path(str(PACKETS/'RE-009-i3910-archive-cleanup/census.py'))['check_cie']
    cie = check_cie(path, name, pos, dyn)
    require(len(lsda) == (204 if inline else 160) and pos == {SCAN: 0x12a4d08, FIRST: 0x1121fd4, SECOND: 0x13a0944}[start], 'unwind')
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    for a in CALLERS[start]:
        parent = max((r for r in rows if r['start'] <= a), key=lambda r: r['start'])
        b = parent['start']
        end = b + word(read(parent['fde'] + 12, 4), 0)
        require(b <= a and a+5 <= end, 'caller FDE')
        decoded = list(md.disasm_lite(read(b, a+5-b), b))
        require(decoded[-1] == (a, 5, 'call', hex(start)), 'call instruction boundary')
        call = read(a, 5)
        require(call[0] == 0xe8 and a+5+word(call, 1) == start, 'caller')
    print('callers', ' '.join(map(hex, CALLERS[start])))
    md.detail = True
    ins = list(md.disasm(target, start))
    require(len(ins) == (762 if inline else 646) and sum(i.size for i in ins) == n, 'decode')
    operands = {i.address-start+i.disp_offset for i in ins
                if i.disp_size == 4 and '[rip ' in i.op_str}
    require(operands == {i for i, r in refs.items() if r[1] != 4}, 'RIP coverage')
    calls = {i.address-start+1 for i in ins if i.bytes[0] == 0xe8}
    require(len(refs) == (102 if inline else 84) and len(calls) == 14, 'field counts')
    fields, bindings, relocs = {}, {}, []
    for i, (sym, kind, add) in sorted(refs.items()):
        require(i in (calls if kind == 4 else operands), 'operand boundary')
        dest = start+i+word(target, i)-add
        require(bindings.setdefault(sym, dest) == dest, 'compiler binding changed')
        fields[i] = dest
        row = dict(offset=i, width=4, type=kind, addend=add, symbol=sym, target_va=hex(dest))
        if kind == 9:
            mode, indirect = dyn[dest]
            require(mode == 'relative' or (mode, indirect, sym) == ('glob', 'memcpy', 'memcpy'),
                    'dynamic resolution')
            row['got'] = [mode, hex(indirect) if mode == 'relative' else indirect]
        relocs.append(row)
    require(calls == {i for i, r in refs.items() if r[1] == 4}, 'direct calls')
    templates(path, name, fields)
    location(dyn, fields[0x82 if inline else 0x6c], b'db/src/db_home.rs', 21, 24)
    location(dyn, fields[0xc64 if inline else 0xa7f], b'alloc/src/collections/btree/map.rs', 306, 46)
    location(dyn, fields[0x613 if inline else 0x5e1], b'std/src/sync/once.rs', 219, 20)
    if inline:
        code = [(offset, role, left if start == FIRST else right)
                for offset, role, left, right in [
            (0x39, 'Display', 0x25eb3b0, 0x5a2edc0),
            (0xe5, 'BTreeMap', 0x245ff70, 0x5223620),
            (0x11f, 'LimitedDisplay', 0x2600610, 0x582a220),
            (0x14b, 'anyhow', 0x2a02000, 0x4ece230),
            (0x362, 'next_back', 0x25fa9c0, 0x5a5d060),
            (0x4f7, 'marker', 0x1696b90, 0x1696b90),
            (0x6c0, 'Debug', 0x2320550, 0x5b3e950),
            (0x6d1, 'Debug', 0x23203c0, 0x5b3e7b0),
            (0x891, 'BTreeSet', 0x23377f0, 0x5431b10),
            (0x9be, 'dying_next', 0x24495b0, 0x51ded00),
            (0xd3d, 'drop_in_place', 0x25f8fd0, 0x5a3ce60),
            (0xd4a, 'drop_in_place', 0x25fa380, 0x5a51480),
            (0xd5c, 'BTreeMap', 0x2472d50, 0x524ebc0),
            (0xd81, '_Unwind_Resume', resume, resume)]]
    else:
        code = [
            (0x23, 'Display', 0x44dbed0), (0xc9, 'LimitedDisplay', 0x41ca900),
            (0xf5, 'anyhow', 0x43030c0), (0x175, 'BTreeMap', 0x391def0),
            (0x33c, 'next_back', 0x44e56d0), (0x4c7, 'marker', 0x1696b90),
            (0x690, 'Debug', 0x3d9ea90), (0x6a1, 'Debug', 0x3d9e9c0),
            (0x861, 'BTreeSet', 0x457dcf0), (0x99e, 'dying_next', 0x3909c40),
            (0xb42, 'drop_in_place', 0x44ddae0), (0xb4f, 'drop_in_place', 0x44e2d50),
            (0xb61, 'BTreeMap', 0x392f780), (0xb86, '_Unwind_Resume', resume),
        ]
    for i, part, va in code:
        require(part in refs[i][0] and fields[i] == va, 'code reference')
    for i, part, dest in [(0x61, 'is_dir', 0x1500a60), (0x80, 'directories', 0x1501290),
                          (0x1c3, 'canonical', 0x15623e0), (0x478, 'is_file', 0x1500d20),
                          (0x4da, 'is_file', 0x1500d20)]:
        if inline:
            i = {0x61: 0x77, 0x80: 0x93, 0x1c3: 0x1ef, 0x478: 0x4a8, 0x4da: 0x50a}[i]
        require(part in refs[i][0] and dyn[fields[i]] == ('relative', dest), 'path helpers')
    state = [i for i, (sym, _, add) in refs.items() if 'BUILD_MODE' in sym and add == 20]
    expected = ([0x1e, 0x171, 0x5a0, 0x5aa, 0x5fb, 0x63e, 0x672, 0xbf7, 0xc3a, 0xc8f]
                if inline else [0x566, 0x570, 0x5c9, 0x60c, 0x645, 0xaaa])
    require(sorted(state) == expected and fields[state[0]] == 0x64f01c0
            and dyn[0x64f01c0] == ('relative', 0x1568de0), 'LazyLock')
    table = fields[0x60c if inline else 0x5da]
    require(table == 0x63fe250 and read(table, 24) == struct.pack('<QQQ', 0, 8, 8)
            and all(dyn[table+i][0] == 'relative' for i in (24, 32)), 'Once table')
    print('Once table', hex(table), [hex(dyn[table+i][1]) for i in (24, 32)])
    diff = [i for i, (b, t) in enumerate(zip(body, target)) if b != t]
    masked = {i+j for i in refs for j in range(4)}
    require(len(diff) == {SCAN: 328, FIRST: 398, SECOND: 330}[start] and len(masked) == 4*len(refs) and set(diff) <= masked, 'coverage')
    # Destinations are observations. Keep the source unplaced and test each
    # operand separately, including the nonstandard state-field addends.
    def agrees(buf):
        return (len(buf) == n and all(buf[i] == b for i, b in enumerate(body) if i not in masked)
                and all(start+i+word(buf, i)-refs[i][2] == d for i, d in fields.items()))
    require(agrees(target) and not agrees(target[:-1]), 'complete extent')
    bad = bytearray(target)
    for i in range(n):
        bad[i] ^= 1
        require(not agrees(bad), 'undetected mutation')
        bad[i] ^= 1
    print('PASS', n, 'one-bit changes including', len(masked), 'operand bytes, shift and truncation')
    return body, dict(start=start, end=start+n, target_sha256=sha(target), source_offset=0 if not inline else 2960,
                      source_body_sha256=sha(body), symbol=name, callers=list(map(hex, CALLERS[start])),
                      fde=hex(pos), compiler_fde=fde.hex(), cie=cie, compiler_lsda=lsda.hex(),
                      lsda_va=hex(pos+17+word(read(pos+17, 4), 0)), differences=diff,
                      unmasked=n-len(masked), raw_equal=n-len(diff), relocations=relocs)


def build_delta(records, bodies_sha, census_sha):
    prefix = HERE.relative_to(ROOT).as_posix()
    b, c = prefix+'/bodies.bin', prefix+'/census.json'
    windows = []
    for k, r in enumerate(records):
        start = r['start']
        label = 'DbHome checkpoint ' + ('scan' if start == SCAN else 'exact height selector')
        windows.append(dict(
            id=WINDOW_PREFIX+format(start, 'x'), component='storage', target='node115',
            start=start, end=r['end'], label=label, target_body_sha256=r['target_sha256'],
            evidence=c, source_kind='first-party clean-room rebuild',
            boundary_basis='ELF FDE, Rust STT_FUNC, E8 xrefs, CFI and LSDA',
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
    require(len(new) == 3, "registered rows")
    storage["windows"].extend(new)
    doc["windows"] = [w for w in doc["windows"] if w not in new]
    shard.write_text(json.dumps(storage, separators=(",", ":"))+"\n", encoding="utf-8")
    fmt = dict(indent=2) if old.startswith(b"{\n") else dict(separators=(",", ":"))
    index.write_text(json.dumps(doc, ensure_ascii=False, **fmt)+"\n", encoding="utf-8")


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('tree', choices=('a', 'b'))
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--register', action='store_true')
    args = parser.parse_args()
    print('RE-009 #3910 Linux x86-64 node #115', SHA)
    standalone = ROOT/f'work/checkpoint13-scan-{args.tree}/objects'
    scan, a = check(standalone, SCAN)
    _, wrapper, size = one(definition(standalone, '15checkpoint_scan5exact17h'))
    require(size == 518, 'out-of-line selector control')
    edges, _, _ = compare(standalone, wrapper, 0x4468c20, size)
    require(edges[0x32] == ('.text.'+a['symbol'], 4, -4), 'wrapper calls scan')
    objects = ROOT/f'work/checkpoint13-exact-{args.tree}/objects'
    require(not list(definition(objects, '15checkpoint_scan4scan17h')), 'scan still outlined')
    first, b = check(objects, FIRST)
    second, c = check(objects, SECOND)
    require(first == second and b['compiler_lsda'] == c['compiler_lsda'], 'shared object')
    pairs = list(zip(b['relocations'], c['relocations']))
    require(sum(x['target_va'] != y['target_va'] for x, y in pairs) == 23, 'paired destinations')
    print('exact selectors share one object, 79 shared and 23 distinct target references')
    blob = scan + first
    report = dict(target_sha256=SHA, records=[a, b, c])
    for name, content in [('bodies.bin', blob), ('census.json', (json.dumps(report, indent=2)+'\n').encode())]:
        if args.write:
            (HERE/name).write_bytes(content)
        require((HERE/name).read_bytes() == content, name)
    if args.register:
        register_storage()
