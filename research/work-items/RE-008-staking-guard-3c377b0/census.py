"""RE-008 #3928. Compare two staking functions and their Once dispatch."""
import hashlib
import io
import json
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
REL = HERE.relative_to(ROOT).as_posix()
sys.path.insert(0, str(ROOT / 'tools'))
from fde_extents import eh_frame_records

DIGEST = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
WINDOW_PREFIX = 'node115-staking-protected-'
FLAGS = ['rustc', '+1.95.0', '--edition=2024', '--crate-type=cdylib', '-Copt-level=3',
         '-Coverflow-checks=yes', '-Ccodegen-units=4', '-Clto=thin', '-Csave-temps',
         'probe.rs', '-o', 'lib.so']
FILE = b'/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/std/src/sync/once.rs'
GUARD, CURRENT, RETIRED = 0x3c377b0, 0x3d3b020, 0x37c1f00
CELL, TABLE, LOC = 0x64fdb90, 0x6493680, 0x64936a8
SHIM, CLOSURE = 0x46e7e30, 0x46dc4d0
NEXT, DROP, MEMCMP = 0x37c5980, 0x3d57b80, 0x64dfb50
TREE = 0x37c3db0
NAV = FILE.split(b'library/')[0] + b'library/alloc/src/collections/btree/navigate.rs'
SLOTS = {0x646ebd8: 0x43a956, 0x646aa60: 0x43a956, CELL: 0x46e7ec0, TABLE+24: SHIM, TABLE+32: CLOSURE, LOC: 0x44e31f,
         0x64936e8: 0x44e31f, 0x64df830: 0x1680c10, 0x64dffd0: 0x5c9d1a0,
         0x64df9f0: 0x5c87d50, 0x64e4f48: 0x3c3f5a0, 0x64e5be8: 0x46f3fc0,
         0x64e7f00: GUARD}
PANIC = [(0x3e, 2, '.data.rel.ro.', 0x64936e8),
         (0x44, 9, 'unwrap_failed', 0x64df830), (0x4a, 9, 'panic_poisoned', 0x64dffd0)]
SPECS = {
    GUARD: ('guard', 807, [
        (0x1f, 2, '4MAIN17', CELL), (0x2e, 2, '4MAIN17', CELL),
        (0x47, 9, 'foundation_validators', 0x64e5be8), (0x6a, 9, 'memcmp', MEMCMP),
        (0x276, 4, 'Copied', CURRENT), (0x2b5, 4, 'adapters..map..Map', RETIRED),
        (0x2dc, 2, '4MAIN17', CELL), (0x2f2, 2, '4MAIN17', CELL),
        (0x2f9, 2, '.data.rel.ro.', TABLE), (0x300, 2, '.data.rel.ro.', LOC),
        (0x310, 9, 'Once4call', 0x64df9f0)]),
    CURRENT: ('adapters..copied..Copied', 526, [
        (0x23, 4, '4next17', NEXT), (0x64, 4, '7discard17', DROP),
        (0x6c, 4, '4next17', NEXT), (0x99, 9, 'signer', 0x64e4f48),
        (0x115, 9, 'memcmp', MEMCMP)]),
    SHIM: ('vtable.shim', 78, PANIC),
    CLOSURE: ('15call_once_force', 78, PANIC),
    NEXT: ('btree..map..Iter', 534, [
        (0x1fb, 2, 'anon.', 0x646ebd8), (0x201, 9, 'unwrap_failed', 0x64df830),
        (0x20a, 2, 'anon.', 0x646aa60), (0x210, 9, 'unwrap_failed', 0x64df830)]),
    TREE: ('btree..map..Iter', 552, [
        (0x20d, 2, 'anon.', 0x646ebd8), (0x213, 9, 'unwrap_failed', 0x64df830),
        (0x21c, 2, 'anon.', 0x646aa60), (0x222, 9, 'unwrap_failed', 0x64df830)]),
}


def check(condition, message):
    if not condition:
        raise ValueError(message)


def sha(b):
    return hashlib.sha256(b).hexdigest()


def record(data, offset):
    n, = struct.unpack_from('<I', data, offset)
    result = data[offset:offset + 4 + n]
    check(n and len(result) == n + 4, 'frame size')
    return result


def extract(obj, sym, data):
    idx = sym['st_shndx']
    sec = obj.get_section(idx)
    body = sec.data()
    check(len(body) == sym['st_size'] and sym['st_value'] == 0, 'partial section')
    symbols = obj.get_section_by_name('.symtab')

    def relocs(section):
        for r in obj.get_section_by_name('.rela'+section.name).iter_relocations():
            ref = symbols.get_symbol(r['r_info_sym'])
            name = ref.name
            if not name or name.startswith('anon.'):
                name = obj.get_section(ref['st_shndx']).name
            yield r['r_offset'], r['r_info_type'], name, r['r_addend']

    fields = list(relocs(sec))
    for _, kind, name, _ in fields:
        if kind == 2:
            target = obj.get_section_by_name(name)
            refs = list(relocs(target))
            data[name] = (target.data(), refs)
            for _, _, dst, _ in refs:
                if dst.startswith('.rodata'):
                    data[name, dst] = (obj.get_section_by_name(dst).data(), [])
    frame = obj.get_section_by_name('.eh_frame')
    edge, = [r for r in relocs(frame) if r[2] == sec.name]
    check(edge[1] == 2 and edge[3] == 0, 'frame PC32')
    start = edge[0] - 8
    fde = record(frame.data(), start)
    cie = record(frame.data(), start + 4 - struct.unpack_from('<I', fde, 4)[0])
    lsda = b''
    if 'btree..map..Iter' in sym.name:
        table = obj.get_section_by_name('.gcc_except_table.' + sym.name)
        lsda = table.data()
        cie_base = start + 4 - struct.unpack_from('<I', fde, 4)[0]
        refs = list(relocs(frame))
        check((start+17, 2, table.name, 0) in refs and
              (cie_base+19, 2, 'DW.ref.rust_eh_personality', 0) in refs, 'frame references')
    return body, fields, cie, fde, lsda


def build(source):
    out, names, data = {}, {}, {}
    with tempfile.TemporaryDirectory(dir=ROOT / 'work') as tmp:
        Path(tmp, 'probe.rs').write_bytes(source)
        subprocess.run(FLAGS, cwd=tmp, check=True)
        for path in Path(tmp).glob('lib.probe.*.rcgu.o'):
            obj = ELFFile(io.BytesIO(path.read_bytes()))
            for sym in obj.get_section_by_name('.symtab').iter_symbols():
                if not sym['st_size'] or sym['st_info'].type != 'STT_FUNC':
                    continue
                for va, (name, _, _) in SPECS.items():
                    if name not in sym.name or (va == GUARD and sym.name != name):
                        continue
                    if va in (NEXT, TREE) and (sym['st_size'] != SPECS[va][1] or '4next17' not in sym.name):
                        continue
                    check(va not in out, 'ambiguous '+name)
                    names[va] = sym.name
                    out[va] = extract(obj, sym, data)
                if 'adapters..map..Map' in sym.name and '8try_fold' in sym.name:
                    names[RETIRED] = sym.name
                    out[RETIRED] = extract(obj, sym, data)
    check(set(out) == set(SPECS) | {RETIRED}, 'missing symbols')
    return out, names, data


def place(va, body, fields):
    _, size, specs = SPECS[va]
    check(len(body) == size and len(fields) == len(specs), 'extent or relocation count')
    result = bytearray(body)
    for (off, kind, symbol, addend), (at, expected, fragment, dest) in zip(fields, specs):
        a = 20 if va == GUARD and at in (0x1f, 0x2f2) else -4
        check((off, kind, addend) == (at, expected, a) and fragment in symbol, 'relocation')
        check(body[off:off+4] == bytes(4), 'RELA field')
        struct.pack_into('<i', result, off, dest + addend - (va + off))
    return bytes(result)


def build_delta(records, bodies_sha, census_sha):
    windows = []
    offset = 0
    for r, label in zip(records, ['Protected signer change guard', 'Current protected signer conflict']):
        va = r['start']
        check(va == [GUARD, CURRENT][len(windows)] and r['placed_sha256'] == r['target_sha256'], label)
        windows.append(dict(id=WINDOW_PREFIX+format(va, 'x'), component='staking', target='node115',
            label=f'{label} ({va:#x})', start=va, end=r['end'], target_body_sha256=r['target_sha256'],
            source=dict(path=REL+'/bodies.bin', encoding='binary', offset=offset, body_sha256=r['placed_sha256']),
            source_kind='first-party clean-room Rust rebuild',
            boundary_basis='Complete #115 FDE, rustc 1.95.0 section and checked x86-64 placements',
            evidence=REL+'/census.json'))
        offset += r['end'] - va
    check(len(windows) == 2, 'missing guard or scan')
    return dict(windows=windows, evidence_sha256={REL+'/census.json': census_sha, REL+'/bodies.bin': bodies_sha})


def run(write):
    version = subprocess.check_output(['rustc', '+1.95.0', '-V'], text=True).strip()
    check(version.startswith('rustc 1.95.0 '), version)
    binary = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
    check(sha(binary) == DIGEST, 'target')
    source = (HERE / 'probe.rs').read_bytes()
    built, names, data = build(source)
    check((built, names, data) == build(source), 'double build')
    elf = ELFFile(io.BytesIO(binary))
    frames = {f['start']: f for f in eh_frame_records(binary)[1]}
    eh = elf.get_section_by_name('.eh_frame')

    def read(va, size, section='.text'):
        sec = elf.get_section_by_name(section)
        off = va - sec['sh_addr']
        check(0 <= off <= sec['sh_size'] - size, 'outside section')
        pos = off + sec['sh_offset']
        return binary[pos:pos+size]

    edges = {}
    for site, op, dest in [
        (0x3c3e959, 'ff15', 0x64e7f00), (0x3c35b3a, 'e8', NEXT),
        (0x37c04fa, 'e8', DROP), (0x3c35c53, 'ff15', MEMCMP),
        (0x46f40b6, '8b05', CELL+24), (0x46f40c0, '488d05', CELL),
        (0x46f40cc, 'ff25', 0x64e5be8), (0x46f40f3, '488d0d', TABLE),
        (0x46f40fa, '4c8d05', LOC), (0x46f410b, 'ff15', 0x64df9f0),
        (0x3d57b9d, '488d0d', 0x7bca70)]:
        ins = read(site, len(op)//2+4)
        check(ins[:-4].hex() == op and site+len(ins)+struct.unpack('<i', ins[-4:])[0] == dest, hex(site))
        edges[hex(site)] = ins.hex()
    for va, end in [(NEXT, 0x37c5b96), (DROP, 0x3d57eca), (0x3c3f5a0, 0x3c3f77d),
                    (RETIRED, 0x37c20ea), (0x46f40b0, 0x46f411d)]:
        check(frames[va]['end'] == end, 'helper FDE')
    check(read(0x3c3f75f, 4).hex() == '66b89500' and read(0x3c3f700, 4).hex() == '66b8a201', 'tags')
    check(read(0x3d57b85, 24).hex() == '0fb7073def0000007f2c83c0c33d9b0000000f879d010000', 'drop range')
    check(read(0x3d57ba4, 9).hex() == '486304814801c8ffe0', 'drop dispatch')
    arm = 0x7bca70 + struct.unpack('<i', read(0x7bca70+4*(0x95-0x3d), 4, '.rodata'))[0]
    check(arm == 0x3d57d3a and read(arm, 6).hex() == '5b415e415fc3', 'missing profile cleanup')
    dyn = elf.get_section_by_name('.rela.dyn')
    slots = {}
    for r in dyn.iter_relocations():
        va = r['r_offset']
        if va in SLOTS or va == MEMCMP:
            check(va not in slots, 'duplicate slot')
            if va == MEMCMP:
                check(r['r_info_type'] == 6, 'GLOB_DAT')
                slots[va] = elf.get_section(dyn['sh_link']).get_symbol(r['r_info_sym']).name
            else:
                check(r['r_info_type'] == 8, 'RELATIVE')
                slots[va] = r['r_addend']
    check(slots == {**SLOTS, MEMCMP: 'memcmp'}, 'slot bindings')

    mapped = {}
    for va in SPECS:
        for field, spec in zip(built[va][1], SPECS[va][2]):
            if field[1] == 2:
                check(mapped.setdefault(spec[3], field[2]) == field[2], 'data alias')
            if spec[3] in names:
                check(names[spec[3]] == field[2], 'cross-unit binding')
    check(built[RETIRED][1][0][2] == names[TREE], 'retirement step')
    for va, size, hints in [(0x646ebd8, 24, [(0, '.rodata')]), (0x646aa60, 24, [(0, '.rodata')]),
                             (CELL, 32, [(0, '9call_once')]), (TABLE, 40, [(24, names[SHIM]), (32, names[CLOSURE])]),
                             (LOC, 24, [(0, '.rodata')]), (0x64936e8, 24, [(0, '.rodata')])]:
        raw, refs = data[mapped[va]]
        check(raw == read(va, size, '.data' if va == CELL else '.data.rel.ro'), 'data '+hex(va))
        check(len(refs) == len(hints), 'data pointer count')
        for (off, kind, name, add), (at, hint) in zip(refs, hints):
            check((off, kind, add) == (at, 1, 0) and hint in name, 'data relocation')
            if hint == '.rodata':
                path = NAV if va in (0x646ebd8, 0x646aa60) else FILE
                check(data[mapped[va], name][0].startswith(path) and read(SLOTS[va], len(path), '.rodata') == path, 'path')

    rows, bodies = [], b''
    for va, (_, size, specs) in SPECS.items():
        f = frames[va]
        check(f['end'] == va+size and (f['lsda'] is not None) == (va in (NEXT, TREE)), 'extent or LSDA')
        body, fields, cie, fde, lsda = built[va]
        target = read(va, size)
        placed = place(va, body, fields)
        check(placed == target, 'comparison '+hex(va))
        tc, tf = [record(binary, eh['sh_offset'] + f[k] - eh['sh_addr']) for k in ('cie', 'fde')]
        if va in (NEXT, TREE):
            check(cie[19:23] == bytes(4) and fde[17:21] == bytes(4), 'unplaced frame')
            check(cie[:19]+cie[23:] == tc[:19]+tc[23:] and
                  fde[12:17]+fde[21:].rstrip(b'\0') == tf[12:17]+tf[21:].rstrip(b'\0'), 'iterator CFI')
            check(len(lsda) == 16 and read(f['lsda'], len(lsda), '.gcc_except_table') == lsda, 'LSDA')
        else:
            check(cie == tc and fde[12:].rstrip(b'\0') == tf[12:].rstrip(b'\0'), 'CFI '+hex(va))
        check(placed != read(va+1, size) and placed != target[:-1], 'boundary')
        for off in range(size):
            bad = bytearray(placed)
            bad[off] ^= 1
            check(bad != target, 'corruption')
        for i, (off, kind, name, add) in enumerate(fields):
            bad = bytearray(placed)
            struct.pack_into('<i', bad, off, specs[i][3]+1+add-va-off)
            check(bad != target, 'destination')
            try:
                place(va, body, fields[:i]+[(off, kind, 'wrong', add)]+fields[i+1:])
            except ValueError:
                pass
            else:
                raise ValueError('symbol substitution')
        rows.append(dict(**f, symbol=names[va], raw=body.hex(), raw_sha256=sha(body),
            target_sha256=sha(target), placed_sha256=sha(placed), fields=fields,
            destinations=[hex(x[3]) for x in specs], raw_equal=sum(x==y for x,y in zip(body,target)),
            placed_equal=size, cie_hex=cie.hex(),
            target_cie=tc.hex(), lsda_hex=lsda.hex(), object_fde=fde.hex(), target_fde=tf.hex()))
        print(hex(va), 'raw', rows[-1]['raw_equal'], '/', size, 'placed', size, '/', size)
        if va in (GUARD, CURRENT):
            bodies += placed
    # Preserve the same-build retirement ordering mismatch, separately rebuilt in its own packet.
    rb, fields = built[RETIRED][:2]
    check(len(rb) == 490 and [(o,k,a) for o,k,_,a in fields] == [(212,4,-4),(341,9,-4)], 'retired layout')
    mask = {i for off, *_ in fields for i in range(off, off+4)}
    diff = [i for i,(x,y) in enumerate(zip(rb,read(RETIRED,490))) if i not in mask and x != y]
    check(diff == [26,27,28,29,30,31,32,36,39,41,42,43,44,49,278,327,367,385,405], 'retired scheduling')
    print('Unregistered same-build retirement differences', diff)
    doc = dict(target=DIGEST, source=sha(source), rustc=version, flags=FLAGS, records=rows,
               slots=slots, edges=edges, cleanup_arm=hex(arm), retired=dict(raw=rb.hex(),fields=fields,diff=diff),
               data={hex(k): [data[v][0].hex(), data[v][1]] for k,v in mapped.items()})
    for filename, value in [('census.json', (json.dumps(doc, indent=2, sort_keys=True)+'\n').encode()), ('bodies.bin', bodies)]:
        path = HERE / filename
        if write:
            path.write_bytes(value)
        check(path.read_bytes() == value, filename)
    print('PASS', DIGEST, 'two builds, FDE/CFI, data, edges, boundary, byte and relocation controls')


if __name__ == '__main__':
    run(sys.argv[1:] == ['--write'])
