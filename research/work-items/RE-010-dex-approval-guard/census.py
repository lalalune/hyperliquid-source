"""Static RE-010 #3920 comparison. Only the guard is a new window."""
import io
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

import elftools
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(HERE.parent / 'RE-007-node115-dex-registry-charge'))
from verify import read, relocations, digest, destination, require, BINARY_PATH, EXPECTED_BINARY_SHA256
import byte_progress as bp
from fde_extents import eh_frame_records

WINDOW_PREFIX = "node115-dex-approval-guard-"
START, END = 0x4527670, 0x4527821
FIND, TREE = 0x455ada0, 0x35bea90
RUST = ["rustc", "+1.95.0", "--edition=2021"]
FLAGS = ["-Copt-level=3", "-Cllvm-args=-inline-threshold=70", "-Coverflow-checks=yes",
         "-Crelocation-model=pie", "-Ccodegen-units=1", "--crate-type=lib", "--emit=obj"]
DROP = 'drop_in_place$LT$guard..L1Error$GT$'
# Source RELA offset -> symbol fragment, kind and #115 linked destination
PINS = {
    0x3e: (DROP, 4, 0x44e0810),
    0xbf: ('11search_tree', 4, TREE),
    0xe9: ('guard4find', 4, FIND),
    0x172: ('.rodata.', 2, 0x7d3212),
    0x179: ('.data.rel.ro.', 2, 0x648c5f8),
    0x180: ('.data.rel.ro.', 2, 0x648b990),
    0x190: ('13unwrap_failed', 9, 0x64df6a0),
    0x19f: (DROP, 4, 0x44e0810),
    0x1a7: ('_Unwind_Resume', 4, 0x63f0a50),
    0x1ad: ('16panic_in_cleanup', 9, 0x64df4c0),
}
LINKS = {0x64e7a90: START, 0x64df6a0: 0x1680c30, 0x64df4c0: 0x1680cab,
         0x648c5f8: 0x44e0810, 0x648c610: 0x46ef6d0, 0x648b990: 0x434c18}


def build_delta(records, bodies_sha, census_sha):
    r, = records
    base = HERE.relative_to(ROOT).as_posix()
    body, doc = base + '/bodies.bin', base + '/census.json'
    return dict(evidence_sha256={body: bodies_sha, doc: census_sha}, windows=[dict(
        id=WINDOW_PREFIX+'4527670', label='DEX clearinghouse approval lookup and reducing guard (0x4527670)',
        component='dex-registry', target='node115', start=START, end=END,
        target_body_sha256=r['target_body_sha256'], evidence=doc,
        source=dict(path=body, encoding='binary', offset=0, length=END-START,
                    body_sha256=r['source_body_sha256']),
        source_kind='first-party clean-room rebuild',
        boundary_basis='Node #115 .eh_frame FDE and rustc 1.95.0 complete guard STT_FUNC',
        relocations=dict(path=doc, pointer=['records', 0, 'relocations']))])


def inspect_target(node, fdes):
    require(fdes[START]['end'] == END and fdes[START]['lsda'], 'FDE/LSDA')
    site = 0x2c20853
    call = read(node, site, 6, '.text')
    require(fdes[0x2c206b0]['end'] == 0x2c20a84 and call[:2] == b'\xff\x15'
            and destination(call, site, 2) == 0x64e7a90, 'caller')
    print(f'caller {site:#x} {call.hex()} via 0x64e7a90')
    rels = {a: (info, add) for a, info, add in struct.iter_unpack(
        '<QQq', node.get_section_by_name('.rela.dyn').data()) if a in LINKS or a == 0x64dfb50}
    for slot, va in LINKS.items():
        require(rels[slot] == (8, va) and (va in fdes or va == 0x434c18), hex(slot))
    stub = read(node, 0x63f0a50, 6, '.plt')
    require(stub[:2] == b'\xff\x25' and destination(stub, 0x63f0a50, 2) == 0x64ee178, 'PLT')
    table = node.get_section_by_name('.rela.plt')
    dyn = node.get_section(table['sh_link'])
    require([dyn.get_symbol(r['r_info_sym']).name for r in table.iter_relocations()
             if r['r_offset'] == 0x64ee178 and r['r_info_type'] == 7] == ['_Unwind_Resume'], 'resume')
    info, add = rels[0x64dfb50]
    require(info & 0xffffffff == 6 and dyn.get_symbol(info >> 32).name == 'memcmp', 'memcmp')
    loc = read(node, 0x648b990, 24, '.data.rel.ro')
    require(loc[8:] == struct.pack('<QII', 37, 11, 29) and
            read(node, 0x434c18, 37, '.rodata') == b'l1/src/dex_registry/clearinghouses.rs', 'Location')


def extract(obj, name):
    func, = [s for s in obj.get_section_by_name('.symtab').iter_symbols()
             if name in s.name and s['st_info']['type'] == 'STT_FUNC']
    sec = obj.get_section(func['st_shndx'])
    require(func['st_value'] == 0 and func['st_size'] == sec.data_size, 'symbol extent')
    return func.name, sec.data(), list(relocations(obj, sec))


def compare(obj, node, fdes, va, fragment):
    symbol, body, rels = extract(obj, fragment)
    frame = fdes[va]
    target = read(node, va, frame['end']-va, '.text')
    rec = dict(symbol=symbol, frame=frame, source_length=len(body), source_body_sha256=digest(body),
               target_body_sha256=digest(target), relocations=[])
    if len(body) != len(target):
        require(va == TREE, 'wrong function size')
        rec['comparison'] = 'extent mismatch'
        return body, rec
    for off, kind, add, sym, ref in rels:
        dest = destination(target, va, off)
        require(add == -4 and body[off:off+4] == bytes(4), sym)
        if va == START:
            part, ty, addr = PINS[off]
            require(part in sym and kind == ty and addr == dest, hex(off))
            if off == 0x172:
                require(ref.data() == read(node, dest, 43, '.rodata'), 'diagnostic')
            if off == 0x179:
                drop, fmt = relocations(obj, ref)
                require(drop[:3] == (0, 1, 0) and DROP in drop[3] and fmt[:3] == (24, 1, 0)
                        and 'Debug' in fmt[3], 'vtable slots')
                require(ref.data()[8:24] == read(node, dest+8, 16, '.data.rel.ro')
                        == struct.pack('<QQ', 112, 16), 'vtable fields')
        else:
            require((sym, kind, dest) == ('memcmp', 9, 0x64dfb50), sym)
        rec['relocations'].append(dict(offset=off, width=4, type=kind, addend=add,
                                       symbol=sym, destination=hex(dest)))
    if va == START:
        require([r[0] for r in rels] == list(PINS), 'relocation set')
    rec['comparison'] = bp.compare(body, target, rec['relocations'])
    require(rec['comparison']['relocation_qualified'], symbol)
    return body, rec


def build(node, fdes):
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as tmp:
        path = Path(tmp)/'guard.o'
        subprocess.run(RUST + FLAGS + ['guard.rs', '-o', path], cwd=HERE, check=True)
        obj = ELFFile(io.BytesIO(path.read_bytes()))
        return [compare(obj, node, fdes, va, name) for va, name in
                [(START, 'guard5guard'), (FIND, 'guard4find'), (TREE, '11search_tree')]]


def controls(target, body, rows):
    fields = {i for off in PINS for i in range(off, off+4)}
    for i in range(len(body)):
        bad = bytearray(target)
        bad[i] ^= 1
        require(bp.compare(body, bad, rows)['relocation_qualified'] == (i in fields), i)
        require(all(destination(bad, START, off) == addr for off, (_, _, addr) in PINS.items())
                == (i not in fields), i)
    require(not bp.compare(body, target, rows[1:])['relocation_qualified'], 'missing relocation')
    try:
        bp.compare(body[:-1], target, rows)
    except ValueError:
        pass
    else:
        raise ValueError('truncation accepted')
    print('Rejected 393 opcode/data flips, 40 displacement-byte flips, missing RELA and truncation')


def main():
    print(' '.join(RUST + FLAGS + ['guard.rs', '-o', 'guard.o']))
    print(subprocess.check_output(RUST[:2]+['-V'], text=True).strip(), 'pyelftools', elftools.__version__)
    data = BINARY_PATH.read_bytes()
    require(digest(data) == EXPECTED_BINARY_SHA256, 'node digest')
    print('node115', digest(data))
    node = ELFFile(io.BytesIO(data))
    fdes = {f['start']: f for f in eh_frame_records(data)[1]}
    inspect_target(node, fdes)
    result = build(node, fdes)
    require(result == build(node, fdes), 'second build')
    for body, row in result:
        print(hex(row['frame']['start']), len(body), row['frame']['end']-row['frame']['start'],
              row['source_body_sha256'], row['comparison'])
    body, rec = result[0]
    rec.update(start=START, end=END, source_offset=0)
    controls(read(node, START, END-START, '.text'), body, rec['relocations'])
    doc = dict(node115=digest(data), rust_source=digest((HERE/'guard.rs').read_bytes()),
               links={hex(k): hex(v) for k, v in LINKS.items()}, records=[rec],
               helpers=[r for _, r in result[1:]])
    raw = (json.dumps(doc, indent=2, sort_keys=True)+'\n').encode()
    for name, content in [('census.json',raw), ('bodies.bin',body)]:
        if sys.argv[1:] == ['--write']:
            (HERE/name).write_bytes(content)
        require((HERE/name).read_bytes() == content, name)
    print('PASS two independent builds, full extent and operand checks')


if __name__ == '__main__':
    main()
