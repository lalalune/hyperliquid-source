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


def _strict_all(iterable):
    """strict-all: like all(), but an empty iterable is False, not vacuously True."""
    items = list(iterable)
    return bool(items) and all(items)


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
    assert sha((PROBE/'MANIFEST.sha256').read_bytes()) == PIN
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
            assert key not in writers
            writers[key] = (elf, sec, rels)
    assert writers.keys() == ROWS.keys()
    return writers, funcs


def fields(elf, sec):
    syms = elf.get_section_by_name('.symtab')
    for r in elf.get_section_by_name('.rela'+sec.name).iter_relocations():
        assert r['r_addend'] == -4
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
    assert lsda.name == '.gcc_except_table.'+sec.name[6:]
    f = elf.get_section_by_name('.eh_frame').data()[pos:pos+64]
    g = read(img, row['fde'], 64)
    assert f[:4] == g[:4] == struct.pack('<I', 60)
    assert f[12:17] == g[12:17] and f[21:] == g[21:]
    assert struct.unpack_from('<I', f, 12)[0] == sec.data_size
    for off, va in [(8, row['start']), (17, row['lsda'])]:
        assert dest(g, row['fde'], off)-4 == va
    assert lsda.data_size == 28 and lsda.data() == read(img, row['lsda'], 28)
    return dict(row, source_fde=f.hex(), target_fde=g.hex(), lsda_hex=lsda.data().hex())


def serializer(img, ends, key, addr, wave):
    packet = ITEMS/f'RE-001-node115-first-party-serialize-wave{wave}-census'
    rec = json.loads((packet/'records.json').read_bytes())['records'][0]
    assert rec['start'] == addr and rec['end'] == ends[addr] and rec['component'] == 'foundation'
    n = ends[addr]-addr
    body = read(img, addr, n)
    src = (packet/'bodies.bin').read_bytes()[rec['source_offset']:][:n]
    assert sha(body) == rec['target_body_sha256'] and sha(src) == rec['source_body_sha256']
    mask = set()
    anchors = []
    for rel in rec['relocations']:
        o = rel['offset']
        assert rel['width'] == 4 and rel['addend'] == -4 and rel['kind'] in (2, 4, 9)
        mask.update(range(o, o+4))
        if rel['kind'] == 2:
            target = dest(body, addr, o)
            if target != 0x466d50:
                anchors.append(target)
    assert _strict_all(i in mask or x == y for i, (x, y) in enumerate(zip(body, src, strict=True)))
    src_text = (HERE/'metrics_extra.rs').read_text().split('pub struct '+key+' {')[1].split('}')[0]
    names = re.findall(r'^    (\w+):', src_text, re.M)
    if key == 'Stats':
        assert names.pop() == 'is_subsampled'
        assert any(dest(body, addr, r['offset']) == 0x1554100 for r in rec['relocations'])
    assert sorted(names) == rec['authenticated_strings']
    for name, site in zip(names, anchors, strict=True):
        assert read(img, site, len(name)) == name.encode()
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
    assert img.within(a, '.text') and a+len(raw) == ends[a]
    target = read(img, a, len(raw))
    bindings, mask, relocations = [], set(), []
    for (off, typ, sym), (role, dst) in zip(rels, expected, strict=True):
        assert (sym == role if role.startswith('_') else role in sym), (role, sym)
        if dst in GOT:
            op = b'\xff\x25' if (a, off) == (0x14c4d00, 134) else b'\xff\x15'
            assert typ == 9 and raw[off-2:off] == op
            assert img.relative[dst] == GOT[dst] and GOT[dst] in ends
        else:
            assert typ == 4 and raw[off-1] == 0xe8 and (dst in ends or dst == RESUME[1])
        assert raw[off:off+4] == bytes(4)
        mask.update(range(off, off+4))
        bindings.append(dict(offset=off, symbol=sym, destination=dst, via_got=GOT.get(dst)))
        relocations.append(dict(offset=off, type=typ, size=4, addend=-4))
    assert len(mask) == 4*len(rels)

    def accepts(data):
        return (len(data) == len(raw) and all(i in mask or x == data[i] for i, x in enumerate(raw))
                and all(dest(data, a, b['offset']) == b['destination'] for b in bindings))

    assert accepts(target) and not accepts(target[:-1]) and not accepts(target+b'\0')
    for j in range(len(target)):
        changed = bytearray(target)
        changed[j] ^= 1
        assert not accepts(changed)
    return dict(start=a, end=ends[a], source_body_sha256=sha(raw), target_body_sha256=sha(target),
                target_hex=target.hex(), bindings=bindings, relocations=relocations,
                fixed=len(raw)-len(mask), raw_equal=sum(x == y for x, y in zip(raw, target)))


def extract(img, ends, unwind_rows, writers, funcs):
    blob, records, helpers, different = b'', [], {}, {}
    for key, (caller, pc, a, ser, wave) in ROWS.items():
        assert caller <= pc and pc+5 <= ends[caller] and read(img, pc, 1) == b'\xe8'
        assert dest(read(img, pc, 5), pc, 1) == a
        elf, sec, rels = writers[key]
        expected = [MALLOC, (f'metrics..{key}$GT$9serialize', ser), FREE, FREE,
                    ('io..error..Error$GT$', 0x14c4d00), FREE, ('5Liner4line', 0x14c37f0),
                    ('21do_reserve_and_handle', 0x14cac50), ERROR, FREE, RESUME]
        raw = sec.data()
        rec = compare(img, ends, a, raw, rels, expected)
        rec.update(record=key, symbol=sec.name[6:], caller=caller, site=pc, source_offset=len(blob),
                   serializer=serializer(img, ends, key, ser, wave),
                   frame=unwind(elf, sec, img, unwind_rows[a]))
        assert len(raw) == 373 and rec['fixed'] == 329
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
                assert len(body) != ends[addr]-addr
                different[hex(addr)] = dict(symbol=name, size=len(body), target_size=ends[addr]-addr,
                                            sha256=sha(body))
                continue
            refs = list(fields(obj, s))
            h = compare(img, ends, addr, body, refs, HELPERS[addr])
            h.update(symbol=name, source_hex=body.hex())
            assert helpers.setdefault(hex(addr), h) == h
            if addr == 0x14cac50:
                queue.append((obj, refs[1][2], 0x14cab60))
    assert set(map(int_hex, helpers)) == HELPERS.keys()
    assert len({r['symbol'] for r in records}) == 3
    assert len({r['source_body_sha256'] for r in records}) == 2
    assert len({r['bindings'][1]['symbol'] for r in records}) == 3
    assert len({r['target_body_sha256'] for r in records}) == 3
    for row in records:
        for other in records:
            if row is other:
                continue
            off = row['bindings'][1]['offset']
            assert dest(bytes.fromhex(row['target_hex']), row['start'], off) != other['serializer']['start']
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
        assert r['start'] == a and r['record'] == key and r['end'] == a+373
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
    assert __debug__
    img = Image(TARGET.read_bytes())
    assert sha(img.data) == SHA
    ends = dict(load_fdes(img.data))
    rows = {r['start']:r for r in eh_frame_records(img.data)[1] if r['start'] in {v[2] for v in ROWS.values()}}
    with tempfile.TemporaryDirectory(dir='work') as d:
        root = Path(d)
        prepare(root)
        blob, doc = extract(img, ends, rows, *build(root, 'a', 2))
        assert (blob, doc) == extract(img, ends, rows, *build(root, 'b', 2))
        assert read(img, 0x1547bea, 8).hex() == '4c89ac2480010000'
        assert read(img, 0x1547d66, 8).hex() == '488d942480010000'
        assert read(img, 0x14c34f0+17, 3).hex() == '488b1a'
        metrics = root/'metrics.rs'
        original = metrics.read_text()
        metrics.write_text(original.replace('frame::<&Sample>', 'frame::<Sample>'))
        direct, _ = build(root, 'direct', 2)
        bad = direct['Sample'][1].data()
        assert bad == blob[:373] and bad != blob[373:746]
        doc['direct_sample_differences'] = [j for j in range(373) if bad[j] != blob[373+j]]
        assert doc['direct_sample_differences'] == [11, 13, 16, 17, 18, 19]
        metrics.write_text(original)
        ctrl, _ = build(root, 'negative', 4)
        doc['four_cgu'] = {k:ctrl[k][1].data().hex() for k in ROWS}
        assert _strict_all(len(x) == 756 for x in doc['four_cgu'].values())
    # The temporary directory changes the LLVM module discriminator.
    # Resolve the exact local symbol before omitting this display suffix.
    grow = doc['helpers']['0x14cab60']
    edge = doc['helpers']['0x14cac50']['bindings'][1]
    assert edge['symbol'] == grow['symbol'] and edge['destination'] == grow['start']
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
            assert (HERE/name).read_bytes() == data


if __name__ == '__main__':
    main()
