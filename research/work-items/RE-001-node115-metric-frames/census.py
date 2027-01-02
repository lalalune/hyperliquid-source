"""RE-001 metric writers, static replay only. MIT."""
import hashlib
import io
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ITEMS = Path('research/work-items')
sys.path[:0] = ['tools', str(ITEMS/'RE-001-node115-fde-component-ownership')]
from ownership import Image, TARGET, SHA, load_fdes
from fde_extents import eh_frame_records

PROBE = ITEMS/'RE-012-node115-json-line-writer'
PIN = '619d0048ba46273c8c878c020f4435945310087374f4d823d26cfb972f48185b'
WINDOW_PREFIX = 'node115-foundation-metric-frame-'
# Caller FDE, call, writer, serializer, previous independent serializer rebuild.
ROWS = {
    'Stats': (0x1547530, 0x15489bb, 0x14c3370, 0x1548f40, 4),
    'Sample': (0x1547530, 0x1547d71, 0x14c34f0, 0x15492c0, 3),
    'Delta': (0x1545900, 0x1545c5b, 0x14c3670, 0x1545eb0, 2),
}
GOT = {0x64df480: 0x6355830, 0x64df4a0: 0x635de30, 0x64df498: 0x141e264}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def run(*args, **kwargs):
    subprocess.run(args, check=True, stdout=sys.stderr, **kwargs)


def prepare(root):
    if not (sha((PROBE/'MANIFEST.sha256').read_bytes()) == PIN):
        raise AssertionError()
    run('sha256sum', '-c', 'MANIFEST.sha256', cwd=PROBE)
    env = dict(os.environ, CARGO_BUILD_JOBS='3', CARGO_NET_OFFLINE='true')
    run('bash', PROBE/'build.sh', root/'deps', env=env)
    shutil.copyfile(HERE/'probe.rs', root/'probe.rs')
    for name, extra in [('records', 'frame'), ('metrics', 'metrics_extra')]:
        src = (PROBE/f'probe/base/src/{name}.rs').read_text()
        src = src.split('crate::filler!')[0]
        (root/f'{name}.rs').write_text(src+'\n'+(HERE/f'{extra}.rs').read_text())


def build(root, tag, units):
    deps = root/'deps/target/release/deps'
    out = root/tag
    out.mkdir()
    args = []
    for lib in ('serde', 'serde_json', 'chrono', 'tikv_jemallocator'):
        path, = deps.glob(f'lib{lib}-*.rlib')
        args += ['--extern', f'{lib}={path}']
    run('rustc', '+1.95.0', '--edition=2021', '--crate-name', 'base', '-Csave-temps',
        '-Copt-level=3', '-Coverflow-checks=yes', '-Clto=thin', f'-Ccodegen-units={units}',
        f'-Ldependency={deps}', *args, '--out-dir', out, root/'probe.rs')
    funcs = {}
    for obj in sorted(out.glob('base.base.*.rcgu.o')):
        elf = ELFFile(io.BytesIO(obj.read_bytes()))
        for sym in elf.get_section_by_name('.symtab').iter_symbols():
            if sym['st_info']['type'] == 'STT_FUNC' and sym['st_shndx'] != 'SHN_UNDEF':
                sec = elf.get_section(sym['st_shndx'])
                if sym['st_value'] == 0 and sym['st_size'] == sec.data_size:
                    funcs.setdefault(sym.name, []).append((elf, sec))
    writers = {}
    for name, pairs in funcs.items():
        if 'records5frame17h' in name:
            (elf, sec), = pairs
            rels = list(fields(elf, sec))
            ser, = [s for _, _, s in rels if '9serialize17h' in s]
            key = re.search(r'metrics\.\.(Stats|Sample|Delta)\$GT\$', ser)[1]
            if not (key not in writers):
                raise AssertionError()
            writers[key] = (elf, sec, rels)
    if not (writers.keys() == ROWS.keys()):
        raise AssertionError()
    return writers, funcs


def fields(elf, sec):
    syms = elf.get_section_by_name('.symtab')
    for r in elf.get_section_by_name('.rela'+sec.name).iter_relocations():
        if not (r['r_addend'] == -4):
            raise AssertionError()
        sym = syms.get_symbol(r['r_info_sym'])
        name = sym.name or elf.get_section(sym['st_shndx']).name.removeprefix('.text.')
        yield r['r_offset'], r['r_info_type'], name


def read(img, va, length):
    off = img.offset(va)
    return img.data[off:off+length]


def dest(data, va, off):
    return va+off+4+struct.unpack_from('<i', data, off)[0]


def unwind(elf, sec, img, row):
    syms = elf.get_section_by_name('.symtab')
    rel = {r['r_offset']: syms.get_symbol(r['r_info_sym'])['st_shndx']
           for r in elf.get_section_by_name('.rela.eh_frame').iter_relocations()}
    pos, = [o-8 for o, k in rel.items() if k == elf.get_section_index(sec.name)]
    lsda = elf.get_section(rel[pos+17])
    if not (lsda.name == '.gcc_except_table.'+sec.name[6:]):
        raise AssertionError()
    f = elf.get_section_by_name('.eh_frame').data()[pos:pos+64]
    g = read(img, row['fde'], 64)
    if not (f[:4] == g[:4] == struct.pack('<I', 60)):
        raise AssertionError()
    if not (f[12:17] == g[12:17] and f[21:] == g[21:]):
        raise AssertionError()
    if not (struct.unpack_from('<I', f, 12)[0] == sec.data_size):
        raise AssertionError()
    for off, va in [(8, row['start']), (17, row['lsda'])]:
        if not (dest(g, row['fde'], off)-4 == va):
            raise AssertionError()
    if not (lsda.data_size == 28 and lsda.data() == read(img, row['lsda'], 28)):
        raise AssertionError()
    return dict(row, source_fde=f.hex(), target_fde=g.hex(), lsda_hex=lsda.data().hex())


def serializer(img, ends, key, addr, wave):
    packet = ITEMS/f'RE-001-node115-first-party-serialize-wave{wave}-census'
    rec = json.loads((packet/'records.json').read_bytes())['records'][0]
    if not (rec['start'] == addr and rec['end'] == ends[addr] and rec['component'] == 'foundation'):
        raise AssertionError()
    n = ends[addr]-addr
    body = read(img, addr, n)
    src = (packet/'bodies.bin').read_bytes()[rec['source_offset']:][:n]
    if not (sha(body) == rec['target_body_sha256'] and sha(src) == rec['source_body_sha256']):
        raise AssertionError()
    mask = set()
    anchors = []
    for rel in rec['relocations']:
        o = rel['offset']
        if not (rel['width'] == 4 and rel['addend'] == -4 and rel['kind'] in (2, 4, 9)):
            raise AssertionError()
        mask.update(range(o, o+4))
        if rel['kind'] == 2:
            target = dest(body, addr, o)
            if target != 0x466d50:
                anchors.append(target)
    if not (all(i in mask or x == y for i, (x, y) in enumerate(zip(body, src, strict=True)))):
        raise AssertionError()
    src_text = (HERE/'metrics_extra.rs').read_text().split('pub struct '+key+' {')[1].split('}')[0]
    names = re.findall(r'^    (\w+):', src_text, re.M)
    if key == 'Stats':
        if not (names.pop() == 'is_subsampled'):
            raise AssertionError()
        if not (any(dest(body, addr, r['offset']) == 0x1554100 for r in rec['relocations'])):
            raise AssertionError()
    if not (sorted(names) == rec['authenticated_strings']):
        raise AssertionError()
    for name, site in zip(names, anchors, strict=True):
        if not (read(img, site, len(name)) == name.encode()):
            raise AssertionError()
    return dict(packet=packet.name, start=addr, end=ends[addr], sha256=sha(body),
                fixed=n-len(mask), fields=dict(zip(names, anchors)))


GOT.update({0x64df580: 0x635a790, 0x64df588: 0x635a7a0, 0x64df590: 0x63577f0})
MALLOC = ('_rjem_malloc', 0x64df480)
FREE = ('_rjem_sdallocx', 0x64df4a0)
ERROR = ('12handle_error', 0x64df498)
RESUME = ('_Unwind_Resume', 0x63f0a50)
HELPERS = {
    0x14c4d00: [FREE]*4+[RESUME],
    0x14cac50: [ERROR, ('11finish_grow17h', 0x14cab60), ERROR],
    0x14cab60: [('_rjem_rallocx', 0x64df580), ('_rjem_realloc', 0x64df588),
                ('_rjem_mallocx', 0x64df590), MALLOC],
}


def compare(img, ends, a, raw, rels, expected):
    if not (img.within(a, '.text') and a+len(raw) == ends[a]):
        raise AssertionError()
    target = read(img, a, len(raw))
    bindings, mask, relocations = [], set(), []
    for (off, typ, sym), (role, dst) in zip(rels, expected, strict=True):
        if not (sym == role if role.startswith('_') else role in sym):
            raise AssertionError((role, sym))
        if dst in GOT:
            op = b'\xff\x25' if (a, off) == (0x14c4d00, 134) else b'\xff\x15'
            if not (typ == 9 and raw[off-2:off] == op):
                raise AssertionError()
            if not (img.relative[dst] == GOT[dst] and GOT[dst] in ends):
                raise AssertionError()
        else:
            if not (typ == 4 and raw[off-1] == 0xe8 and (dst in ends or dst == RESUME[1])):
                raise AssertionError()
        if not (raw[off:off+4] == bytes(4)):
            raise AssertionError()
        mask.update(range(off, off+4))
        bindings.append(dict(offset=off, symbol=sym, destination=dst, via_got=GOT.get(dst)))
        relocations.append(dict(offset=off, type=typ, size=4, addend=-4))
    if not (len(mask) == 4*len(rels)):
        raise AssertionError()

    def accepts(data):
        return (len(data) == len(raw) and all(i in mask or x == data[i] for i, x in enumerate(raw))
                and all(dest(data, a, b['offset']) == b['destination'] for b in bindings))

    if not (accepts(target) and not accepts(target[:-1]) and not accepts(target+b'\0')):
        raise AssertionError()
    for j in range(len(target)):
        changed = bytearray(target)
        changed[j] ^= 1
        if not (not accepts(changed)):
            raise AssertionError()
    return dict(start=a, end=ends[a], source_body_sha256=sha(raw), target_body_sha256=sha(target),
                target_hex=target.hex(), bindings=bindings, relocations=relocations,
                fixed=len(raw)-len(mask), raw_equal=sum(x == y for x, y in zip(raw, target)))


def extract(img, ends, unwind_rows, writers, funcs):
    blob, records, helpers, different = b'', [], {}, {}
    for key, (caller, pc, a, ser, wave) in ROWS.items():
        if not (caller <= pc and pc+5 <= ends[caller] and read(img, pc, 1) == b'\xe8'):
            raise AssertionError()
        if not (dest(read(img, pc, 5), pc, 1) == a):
            raise AssertionError()
        elf, sec, rels = writers[key]
        expected = [MALLOC, (f'metrics..{key}$GT$9serialize', ser), FREE, FREE,
                    ('io..error..Error$GT$', 0x14c4d00), FREE, ('5Liner4line', 0x14c37f0),
                    ('21do_reserve_and_handle', 0x14cac50), ERROR, FREE, RESUME]
        raw = sec.data()
        rec = compare(img, ends, a, raw, rels, expected)
        rec.update(record=key, symbol=sec.name[6:], caller=caller, site=pc, source_offset=len(blob),
                   serializer=serializer(img, ends, key, ser, wave),
                   frame=unwind(elf, sec, img, unwind_rows[a]))
        if not (len(raw) == 373 and rec['fixed'] == 329):
            raise AssertionError()
        records.append(rec)
        blob += raw
        queue = [(elf, sym, dst) for (_, _, sym), (_, dst) in zip(rels, expected)
                 if dst in ends and dst not in GOT]
        while queue:
            parent, name, addr = queue.pop()
            candidates = funcs[name]
            local = [(obj, s) for obj, s in candidates if obj is parent]
            (obj, s), = local or candidates
            body = s.data()
            if addr not in HELPERS:
                if not (len(body) != ends[addr]-addr):
                    raise AssertionError()
                different[hex(addr)] = dict(symbol=name, size=len(body), target_size=ends[addr]-addr,
                                            sha256=sha(body))
                continue
            refs = list(fields(obj, s))
            h = compare(img, ends, addr, body, refs, HELPERS[addr])
            h.update(symbol=name, source_hex=body.hex())
            if not (helpers.setdefault(hex(addr), h) == h):
                raise AssertionError()
            if addr == 0x14cac50:
                queue.append((obj, refs[1][2], 0x14cab60))
    if not (set(map(int_hex, helpers)) == HELPERS.keys()):
        raise AssertionError()
    if not (len({r['symbol'] for r in records}) == 3):
        raise AssertionError()
    if not (len({r['source_body_sha256'] for r in records}) == 2):
        raise AssertionError()
    if not (len({r['bindings'][1]['symbol'] for r in records}) == 3):
        raise AssertionError()
    if not (len({r['target_body_sha256'] for r in records}) == 3):
        raise AssertionError()
    for row in records:
        for other in records:
            if row is other:
                continue
            off = row['bindings'][1]['offset']
            if not (dest(bytes.fromhex(row['target_hex']), row['start'], off) != other['serializer']['start']):
                raise AssertionError()
    return blob, dict(sha256=SHA, reference_manifest=PIN, records=records, helpers=helpers,
                      different_extents=different)


def int_hex(text):
    return int(text, 16)


def build_delta(records, bodies_sha, census_sha):
    path = str(ITEMS/HERE.name)
    src, ev = path+'/bodies.bin', path+'/census.json'
    windows = []
    for i, (key, r) in enumerate(zip(ROWS, records, strict=True)):
        a = ROWS[key][2]
        if not (r['start'] == a and r['record'] == key and r['end'] == a+373):
            raise AssertionError()
        windows.append(dict(
            id=WINDOW_PREFIX+f'{a:x}', component='foundation', target='node115',
            label=f'Metric JSON line writer for {key} ({a:#x})', start=a, end=a+373,
            target_body_sha256=r['target_body_sha256'], source_kind='first-party clean-room rebuild',
            boundary_basis='Complete #115 FDE and distinct rustc 1.95.0 ThinLTO symbol, 11 checked calls, CFI and LSDA',
            evidence=ev, source=dict(path=src, encoding='binary', offset=r['source_offset'],
                                     length=373, body_sha256=r['source_body_sha256']),
            relocations=dict(path=ev, pointer=['records', i, 'relocations'])))
    return dict(windows=windows, evidence_sha256={src:bodies_sha, ev:census_sha})


def main():
    if not (__debug__):
        raise AssertionError()
    img = Image(TARGET.read_bytes())
    if not (sha(img.data) == SHA):
        raise AssertionError()
    ends = dict(load_fdes(img.data))
    rows = {r['start']:r for r in eh_frame_records(img.data)[1] if r['start'] in {v[2] for v in ROWS.values()}}
    with tempfile.TemporaryDirectory(dir='work') as d:
        root = Path(d)
        prepare(root)
        blob, doc = extract(img, ends, rows, *build(root, 'a', 2))
        if not ((blob, doc) == extract(img, ends, rows, *build(root, 'b', 2))):
            raise AssertionError()
        if not (read(img, 0x1547bea, 8).hex() == '4c89ac2480010000'):
            raise AssertionError()
        if not (read(img, 0x1547d66, 8).hex() == '488d942480010000'):
            raise AssertionError()
        if not (read(img, 0x14c34f0+17, 3).hex() == '488b1a'):
            raise AssertionError()
        metrics = root/'metrics.rs'
        original = metrics.read_text()
        metrics.write_text(original.replace('frame::<&Sample>', 'frame::<Sample>'))
        direct, _ = build(root, 'direct', 2)
        bad = direct['Sample'][1].data()
        if not (bad == blob[:373] and bad != blob[373:746]):
            raise AssertionError()
        doc['direct_sample_differences'] = [j for j in range(373) if bad[j] != blob[373+j]]
        if not (doc['direct_sample_differences'] == [11, 13, 16, 17, 18, 19]):
            raise AssertionError()
        metrics.write_text(original)
        ctrl, _ = build(root, 'negative', 4)
        doc['four_cgu'] = {k:ctrl[k][1].data().hex() for k in ROWS}
        if not (all(len(x) == 756 for x in doc['four_cgu'].values())):
            raise AssertionError()
    # The temporary directory changes the LLVM module discriminator.
    # Resolve the exact local symbol before omitting this display suffix.
    grow = doc['helpers']['0x14cab60']
    edge = doc['helpers']['0x14cac50']['bindings'][1]
    if not (edge['symbol'] == grow['symbol'] and edge['destination'] == grow['start']):
        raise AssertionError()
    grow['symbol'] = edge['symbol'] = re.sub(r'\.llvm\.\d+$', '', grow['symbol'])
    print('node 115', SHA)
    for r in [*doc['records'], *doc['helpers'].values()]:
        print(hex(r['start']), r['end']-r['start'], 'raw', r['raw_equal'], 'fixed', r['fixed'],
              'checked', len(r['bindings']))
    for va, v in doc['different_extents'].items():
        print(va, 'probe', v['size'], 'target', v['target_size'])
    print('Two builds agree. Three symbols, two unplaced shapes, three serializer targets.')
    print('CFI and 28 LSDA bytes per writer agree. Four CGUs give 378 each.')
    print('Direct Sample differs at', doc['direct_sample_differences'])
    print('One flip per byte, truncation, extension and wrong serializer controls rejected.')
    for name, data in [('bodies.bin', blob), ('census.json', (json.dumps(doc, indent=2)+'\n').encode())]:
        if sys.argv[1:] == ['--write']:
            (HERE/name).write_bytes(data)
        else:
            if not ((HERE/name).read_bytes() == data):
                raise AssertionError()


if __name__ == '__main__':
    main()
