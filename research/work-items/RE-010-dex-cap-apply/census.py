"""RE-010 #3920. Unlinked cap updates and a separate conditional link check."""
import importlib.util
import io
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
spec = importlib.util.spec_from_file_location('sweeps', HERE.parent/'RE-010-dex-sweep-copies/census.py')
sweeps = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sweeps)
from verify import read, relocations, digest, destination, require, BINARY_PATH, EXPECTED_BINARY_SHA256
from fde_extents import eh_frame_records
import byte_progress as bp

WINDOW_PREFIX = 'node115-dex-cap-apply-'
STARTS = [0x2c44900, 0x55a6f90]
CALLERS = [[(0x2c47660, 0x2c4912b)], [(0x55aca20, 0x55ae4eb), (0x55b2720, 0x55b41eb)]]
# Rust name fragment, relocation type, lower and upper link assignments
PINS = {
    0x106: ('5erase17h', 4, 0x2dcd2b0, 0x4ddda90),
    0x176: ('4step17h', 4, 0x2391270, 0x513c740),
    0x1c2: ('support..L1Error', 4, 0x44e0810, 0x44e0810),
    0x202: ('3put17h', 4, 0x2dc3ef0, 0x4dd5560),
    0x297: ('_rjem_sdallocx', 9, 0x64df4a0, 0x64df4a0),
    0x2c7: ('10dying_next', 4, 0x2447830, 0x51da3a0),
    0x2ef: ('.rodata.', 2, 0x7d3212, 0x7d3212),
    0x2f6: ('.data.rel.ro.', 2, 0x648c5f8, 0x648c5f8),
    0x2fd: ('.data.rel.ro.', 2, 0x648b9a8, 0x648b9a8),
    0x30d: ('13unwrap_failed', 9, 0x64df6a0, 0x64df6a0),
    0x31c: ('support..L1Error', 4, 0x44e0810, 0x44e0810),
    0x324: ('16panic_in_cleanup', 9, 0x64df4c0, 0x64df4c0),
    0x330: ('drop_in_place$LT$caps..map..L1Map', 4, 0x2c8f590, 0x562a860),
    0x338: ('_Unwind_Resume', 4, 0x63f0a50, 0x63f0a50),
    0x33e: ('16panic_in_cleanup', 9, 0x64df4c0, 0x64df4c0),
}
LINKS = {0x64efa28: 0x5cad7b0, 0x64df4a0: 0x635de30, 0x64df6a0: 0x1680c30,
         0x64df4c0: 0x1680cab, 0x648c5f8: 0x44e0810, 0x648c610: 0x46ef6d0, 0x648b9a8: 0x434c18}


def build_delta(records, bodies_sha, census_sha):
    base = HERE.relative_to(ROOT).as_posix()
    body, doc = base+'/bodies.bin', base+'/census.json'
    rows = []
    for i, r in enumerate(records):
        rows.append(dict(id=WINDOW_PREFIX+format(r['start'], 'x'), component='dex-registry',
                         label=f"Apply resolved open interest caps via clearinghouses ({r['start']:#x})",
                         target='node115', start=r['start'], end=r['end'], evidence=doc,
                         target_body_sha256=r['target_body_sha256'],
                         source=dict(path=body, encoding='binary', offset=0, length=834,
                                     body_sha256=bodies_sha),
                         source_kind='first-party clean-room rebuild',
                         boundary_basis='Full #115 .eh_frame FDE and unlinked rustc 1.95.0 apply STT_FUNC',
                         relocations=dict(path=doc, pointer=['records', i, 'relocations'])))
    return dict(evidence_sha256={body: bodies_sha, doc: census_sha}, windows=rows)


def build(cache, out, negative=False):
    deps = cache/'release/deps'
    args = ['rustc', '+1.95.0', '--edition=2024', '--crate-name', 'caps',
            '-L', 'dependency='+str(deps)]
    for lib in ['support', 'tikv_jemallocator']:
        path, = sorted(deps.glob('lib'+lib+'-*.rlib'))
        args += ['--extern', lib+'='+str(path)]
    if not negative:
        subprocess.run(args+['--test', 'caps.rs', '-o', out/'tests'], cwd=HERE, check=True)
        subprocess.run([out/'tests', '--test-threads=1'], check=True)
    flags = ['-Copt-level=3', '-Coverflow-checks=yes', '-Clto=thin', '-Ccodegen-units=16',
             '-Csave-temps', '--emit=obj', '--out-dir', out]
    subprocess.run(args+flags+(['--cfg', 'direct_iter'] if negative else [])+['caps.rs'],
                   cwd=HERE, check=True)
    hits = []
    for path in sorted(out.glob('caps.caps*.rcgu.o')):
        obj = ELFFile(io.BytesIO(path.read_bytes()))
        for func in obj.get_section_by_name('.symtab').iter_symbols():
            if func.name.startswith('_ZN4caps5apply17h') and func['st_info']['type'] == 'STT_FUNC':
                sec = obj.get_section(func['st_shndx'])
                require(func['st_value'] == 0 and func['st_size'] == sec.data_size, 'symbol')
                hits.append((obj, func.name, sec))
    hit, = hits
    return hit


def check_data(obj, node, refs):
    for off, n in [(0x2ef,43), (0x2f6,32), (0x2fd,24)]:
        sec = refs[off][4]
        require(sec.data() == read(node, PINS[off][2], n,
                                   '.rodata' if off == 0x2ef else '.data.rel.ro'), off)
    drop, fmt = relocations(obj, refs[0x2f6][4])
    require(drop[:3] == (0,1,0) and drop[3] == refs[0x1c2][3] == refs[0x31c][3]
            and fmt[:3] == (24,1,0) and 'Debug' in fmt[3], 'vtable')
    path, = relocations(obj, refs[0x2fd][4])
    require(path[:3] == (0,1,0) and path[4].data()[:37] ==
            read(node, 0x434c18, 37, '.rodata') == b'l1/src/dex_registry/clearinghouses.rs', 'path')


def check(hit, node, frames):
    obj, name, sec = hit
    body = sec.data()
    require(len(body) == 834, len(body))
    refs = {r[0]: r for r in relocations(obj, sec)}
    require(list(refs) == list(PINS), 'fields')
    check_data(obj, node, refs)
    records = []
    for i, va in enumerate(STARTS):
        frame = frames[va]
        require(frame['end'] == va+len(body), 'FDE')
        target = read(node, va, len(body), '.text')
        for caller, site in CALLERS[i]:
            edge = read(node, site, 5, '.text')
            require(caller <= site <= frames[caller]['end']-5 and edge[0] == 232
                    and destination(edge, site, 1) == va, 'caller')
            print(hex(caller), hex(site), edge.hex(), '->', hex(va))
        unwind = sweeps.unwind(obj, name, node, frame)
        placed = bytearray(body)
        rows = []
        for off, (part, typ, lo, hi) in PINS.items():
            _, kind, add, sym, ref = refs[off]
            addr = (lo, hi)[i]
            require(part in sym and kind == typ and add == -4 and body[off:off+4] == bytes(4),
                    (off, sym))
            require(destination(target, va, off) == addr, off)
            struct.pack_into('<i', placed, off, addr+add-va-off)
            row = dict(offset=off, width=4, type=kind, addend=add, symbol=sym.split('.llvm.')[0],
                       destination=hex(addr))
            if kind == 4 and addr != 0x63f0a50:
                require(body[off-1] == 232, 'call')
                row['callee_bytes'] = frames[addr]['end']-addr
            rows.append(row)
        result = bp.compare(body, target, rows)
        require(result['relocation_qualified'] and placed == target, 'text')
        require(not bp.compare(body, target, rows[1:])['relocation_qualified'], 'missing RELA')
        for row in rows:
            off = row['offset']
            bad = bytearray(target)
            bad[off] ^= 1
            require(bp.compare(body,bad,rows)['relocation_qualified'] and
                    destination(bad,va,off) != int(row['destination'],16), 'redirect')
        bad = bytearray(target)
        bad[0x1a9] ^= 1
        require(not bp.compare(body,bad,rows)['relocation_qualified'], 'bound mutation')
        print(hex(va), name, result, 'placed', digest(placed))
        records.append(dict(start=va, end=frame['end'], source_offset=0, source_body_sha256=digest(body), frame=frame, unwind=unwind,
                            callers=CALLERS[i], symbol=name, relocations=rows,
                            target_body_sha256=digest(target), comparison=result))
    return records, body


def helpers(out, hit, node, frames):
    """Follow same-build tail jumps, never infer helper identity from a caller."""
    obj, _, sec = hit
    symbols = {}
    for f in sorted(out.glob('caps.caps*.rcgu.o')):
        unit = ELFFile(io.BytesIO(f.read_bytes()))
        for s in unit.get_section_by_name('.symtab').iter_symbols():
            if s['st_info']['type'] == 'STT_FUNC' and s['st_size']:
                symbols[s.name] = (unit, unit.get_section(s['st_shndx']))
    for off, _, _, name, ref in relocations(obj, sec):
        if off not in (0x106,0x176,0x1c2,0x202,0x2c7,0x330):
            continue
        if off in (0x106,0x176,0x202):
            require(ref.data() == b'\xe9'+bytes(4), 'expected tail jump')
            link, = relocations(obj,ref)
            require(link[:3] == (1,4,-4), 'tail field')
            name = link[3]
        unit, func = symbols[name.removeprefix('.text.')]
        body = func.data()
        fields = []
        table = unit.get_section_by_name('.rela'+func.name)
        if table:
            for r in table.iter_relocations():
                require(r['r_info_type'] in (2,4,9), 'unexpected helper field')
                fields.append(dict(offset=r['r_offset'],width=4,type=r['r_info_type'],addend=r['r_addend']))
        print('callee', hex(off), name.split('.llvm.')[0], len(body), digest(body))
        for addr in sorted(set(PINS[off][2:])):
            size = frames[addr]['end']-addr
            if size != len(body):
                print(hex(addr), 'extent mismatch', size)
                continue
            comparison = bp.compare(body, read(node,addr,size,'.text'), fields)
            print(hex(addr), 'fields', [f['offset'] for f in fields], comparison)


def replay(cache):
    data = BINARY_PATH.read_bytes()
    require(digest(data) == EXPECTED_BINARY_SHA256, 'node')
    node = ELFFile(io.BytesIO(data))
    frames = {x['start']:x for x in eh_frame_records(data)[1]}
    relative = {off:add for off, info, add in struct.iter_unpack('<QQq',
                node.get_section_by_name('.rela.dyn').data()) if info == 8 and off in LINKS}
    require(relative == LINKS, 'dynamic addends')
    probe = HERE.parent/'RE-007-node115-dex-registry-pdi-sweep/probe'
    subprocess.run(['cargo','+1.95.0','build','--offline','--locked','--release','-j5','--quiet'],
                   cwd=probe, check=True, env=dict(os.environ, CARGO_TARGET_DIR=str(cache),
                                                  RUSTFLAGS='-C save-temps'))
    results = []
    for neg in [False, False, True]:
        with tempfile.TemporaryDirectory(dir=ROOT/'work') as tmp:
            hit = build(cache, Path(tmp), neg)
            if neg:
                wrong = hit[2].data()
                print('direct iterator negative', len(wrong), digest(wrong))
                require(len(wrong) != 834, 'negative control')
            else:
                if not results:
                    helpers(Path(tmp), hit, node, frames)
                results.append(check(hit, node, frames))
    require(results[0] == results[1], 'two builds')
    records, body = results[0]
    doc = dict(node115=digest(data), source_body_sha256=digest(body),
               relative={hex(k):hex(v) for k,v in LINKS.items()}, records=records)
    return json.dumps(doc, indent=2).encode()+b'\n', body


if __name__ == '__main__':
    print(EXPECTED_BINARY_SHA256, subprocess.check_output(['rustc','+1.95.0','-V'],text=True).strip())
    for name, data in zip(('census.json','bodies.bin'), replay(Path(sys.argv[1]).resolve())):
        if sys.argv[2:] == ['--write']:
            (HERE/name).write_bytes(data)
        require((HERE/name).read_bytes() == data, name)
        print(name, digest(data))
    print('PASS both FDEs, 30 redirects, bounds, missing RELAs, negative build')
