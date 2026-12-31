"""RE-008 #3928, partial pending-vote tally comparison. No registry update."""
import hashlib
import io
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

import capstone
from elftools.elf.elffile import ELFFile

sys.path.insert(0, 'tools')
from fde_extents import eh_frame_records

HERE = Path(__file__).resolve().parent
NODE = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
FLAGS = ['rustc', '+1.95.0', '--edition=2024', '--crate-type=cdylib', '-Copt-level=3',
         '-Coverflow-checks=yes', '-Ccodegen-units=16', '-Clto=thin', '-Csave-temps',
         '-Cllvm-args=-threads=2', '-Cllvm-args=-inline-threshold=150', '-Cllvm-args=-import-instr-limit=75']
# counter, caller site, outer iterator, ring search, tree search
CASES = [(0x4353610, 0x368ff9f, 0x37c6bf0, 0x4552ba0, 0x35bda30),
         (0x4352850, 0x368c01e, 0x37ca060, 0x4552770, 0x35bd570),
         (0x4353290, 0x368e91f, 0x37ca060, 0x45521d0, 0x35bd940)]


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def sha(data):
    return hashlib.sha256(data).hexdigest()


binary = Path('artifacts/node/115/hl-node').read_bytes()
check(sha(binary) == NODE, 'digest')
elf = ELFFile(io.BytesIO(binary))
frames = {r['start']: r for r in eh_frame_records(binary)[1]}
cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
cs.detail = True


def read(va, n):
    off, = elf.address_offsets(va)
    return binary[off:off+n]


def body(va):
    return read(va, frames[va]['end']-va)


def references(data, va):
    fields = {}
    ins = list(cs.disasm(data, va))
    check(sum(i.size for i in ins) == len(data), 'full decode')
    for i in ins:
        for op in i.operands:
            if op.type == capstone.x86.X86_OP_MEM and op.mem.base == capstone.x86.X86_REG_RIP:
                fields[i.address-va+i.disp_offset] = i.address+i.size+i.disp
            elif i.mnemonic == 'call' and op.type == capstone.x86.X86_OP_IMM:
                fields[i.address-va+i.imm_offset] = op.imm
    return len(ins), fields


def trace(va, site, outer, ring, tree):
    data = body(va)
    check(len(data) == 889 and frames[va]['lsda'] is None, 'counter extent')
    check(read(site, 5) == b'\xe8'+struct.pack('<i', va-site-5), 'incoming call')
    n, refs = references(data, va)
    check(n == 224 and refs == {
        214: outer, 580: 0x37c7030, 615: ring, 724: 0x37c7030, 767: tree,
        866: 0x6487748, 872: 0x64df520, 879: 0x6487a00, 885: 0x64df848}, 'tally edges')
    print(hex(va), 'caller', hex(site), n, 'instructions', [hex(x) for x in refs.values()])
    return dict(frame=frames[va], caller=site, raw=data.hex(), refs=refs,
                helpers=[frames[x] for x in (outer, 0x37c7030, ring, tree)])


def panic_locations(obj, tab, fields):
    slots = {a: v for a, k, v in struct.iter_unpack('<QQq', elf.get_section_by_name('.rela.dyn').data())
             if k == 8 and a in (0x6487748, 0x6487a00, 0x64df520, 0x64df848)}
    cases = [
        (0x6487748, 0x43dae7, 'traits/accum.rs', 204, 1, 'add', 0x64df520, 0x1681da0),
        (0x6487a00, 0x43bb56, 'adapters/filter.rs', 243, 17, 'sub', 0x64df848, 0x1681e40),
    ]
    rows = []
    for i, (va, ptr, tail, line, column, op, got, callee) in enumerate(cases):
        _, kind, add, section = fields[5+i*2]
        _, indirect, disp, symbol = fields[6+i*2]
        check((kind, add, indirect, disp) == (2, -4, 9, -4), 'location and panic fields')
        check('panic_const_'+op+'_overflow' in symbol, 'overflow operation')
        check(slots[va] == ptr and slots[got] == callee and callee in frames, 'dynamic slots')
        path = ('/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/core/src/iter/'+tail).encode()
        loc = obj.get_section_by_name(section).data()
        check(loc == read(va, 24) == struct.pack('<QQII', 0, len(path), line, column), 'location')
        r, = obj.get_section_by_name('.rela'+section).iter_relocations()
        check((r['r_offset'], r['r_info_type']) == (0, 1), 'path pointer')
        sym = tab.get_symbol(r['r_info_sym'])
        data = obj.get_section(sym['st_shndx']).data()
        start = sym['st_value'] + r['r_addend']
        check(start >= 0 and data[start:start+len(path)] == read(ptr, len(path)) == path, 'path')
        check(read(ptr+1, len(path)) != path and loc != read(cases[1-i][0], 24), 'shift or swap')
        rows.append(dict(va=va, location=loc.hex(), path=path.decode(), pointer=ptr, got=got,
                         callee=frames[callee], operation=op, object_path_offset=start))
    return rows


def build(source, flags):
    with tempfile.TemporaryDirectory(dir='work') as d:
        root = Path(d)
        (root/'probe.rs').write_bytes(source)
        subprocess.run(FLAGS+flags+['probe.rs', '-o', 'lib.so'], cwd=root, check=True)
        found = {}
        for p in root.glob('lib.probe.*.rcgu.o'):
            obj = ELFFile(io.BytesIO(p.read_bytes()))
            tab = obj.get_section_by_name('.symtab')
            for sym in tab.iter_symbols():
                if sym['st_info'].type != 'STT_FUNC' or not sym['st_size']:
                    continue
                for key in ('5total17', '16binary_search_by17', '11search_tree17'):
                    if key not in sym.name:
                        continue
                    sec = obj.get_section(sym['st_shndx'])
                    check(not sym['st_value'] and sym['st_size'] == sec.data_size and key not in found, 'extent')
                    fields = []
                    for r in obj.get_section_by_name('.rela'+sec.name).iter_relocations():
                        ref = tab.get_symbol(r['r_info_sym'])
                        name = ref.name or obj.get_section(ref['st_shndx']).name
                        fields.append((r['r_offset'], r['r_info_type'], r['r_addend'], name))
                    found[key] = dict(symbol=sym.name, raw=sec.data().hex(), fields=fields)
                    if key == '5total17':
                        found[key]['panic_locations'] = panic_locations(obj, tab, fields)
        return found


def compare_search(obj, va):
    raw = bytes.fromhex(obj['raw'])
    target = body(va)
    placed = bytearray(raw)
    for off, kind, add, symbol in obj['fields']:
        check((kind, add, symbol) == (9, -4, 'memcmp') and raw[off:off+4] == bytes(4), 'search field')
        struct.pack_into('<i', placed, off, 0x64dfb50-va-off+add)
    check(placed == target and placed != read(va+1, len(raw)), 'search placement '+hex(va))
    for off, *_ in obj['fields']:
        wrong = placed.copy()
        wrong[off] ^= 8
        check(wrong != target, 'displaced GOT')
    obj.update(start=va, placed=placed.hex(), raw_equal=sum(x == y for x, y in zip(target, raw)))
    print(hex(va), 'raw', obj['raw_equal'], 'placed', len(raw))


def main():
    dyn = elf.get_section_by_name('.dynsym')
    hits = [(kind, dyn.get_symbol(kind >> 32).name, add) for addr, kind, add in
            struct.iter_unpack('<QQq', elf.get_section_by_name('.rela.dyn').data()) if addr == 0x64dfb50]
    check(len(hits) == 1 and hits[0][0] & 0xffffffff == 6 and hits[0][1:] == ('memcmp', 0), 'GOT')
    check(read(0x4552260, 4) == bytes.fromhex('486bcd68'), '104-byte negative control')
    rows = [trace(*case) for case in CASES]
    check(read(0x368ffa4, 6) == bytes.fromhex('483d97080000') and
          read(0x368ffaf, 6) == bytes.fromhex('0f874bfbffff'), 'unsigned limit')
    skip = {p+i for p in rows[0]['refs'] for i in range(4)}
    first, second, third = [bytes.fromhex(row['raw']) for row in rows]

    def changes(x, y):
        return [i for i, (a, b) in enumerate(zip(x, y, strict=True)) if a != b and i not in skip]

    check(not changes(second, third) and changes(first, second) == [0xbc, 0xc5, 0x340], 'specializations')
    check([first[i] for i in changes(first, second)] == [64, 24, 24] and
          [second[i] for i in changes(first, second)] == [48, 8, 8], 'stride and value offset')
    src = (HERE/'probe.rs').read_bytes()
    with tempfile.TemporaryDirectory(dir='work') as d:
        tests = Path(d)/'tests'
        subprocess.run(FLAGS[:3]+['--test', HERE/'probe.rs', '-o', tests], check=True)
        result = subprocess.check_output([tests, '--test-threads=1'], text=True)
        check('2 passed; 0 failed' in result, 'tests')
        print([s for s in result.splitlines() if s.startswith('test tests::')])
    for case, row, flags in zip(CASES[:2], rows[:2], [[], ['--cfg', 'profile']], strict=True):
        obj = build(src, flags)
        check(obj == build(src, flags), 'repeat')
        total = obj['5total17']
        raw = bytes.fromhex(total['raw'])
        check([v for r in total['panic_locations'] for v in (r['va'], r['got'])] ==
              [row['refs'][k] for k in (866, 872, 879, 885)], 'panic binding')
        print(hex(case[0]), 'accum.rs 204:1 add, filter.rs 243:17 sub, paths and GOT checked')
        print(hex(case[0]), 'Rust', len(raw), 'target 889', 'RELA', len(total['fields']))
        check(len(raw) == 876 and [f[0] for f in total['fields']] ==
              [198, 468, 567, 676, 719, 853, 859, 866, 872], 'review new tally')
        check(all(f[2] == -4 for f in total['fields']) and
              [f[1] for f in total['fields']] == [4]*5+[2, 9, 2, 9], 'tally RELA')
        for i, name in enumerate(('4step', '4step', 'binary_search_by', '4step', 'search_tree')):
            check(name in total['fields'][i][3], 'call sequence')
        check(total['fields'][1][3] == total['fields'][3][3] != total['fields'][0][3], 'iterator reuse')
        for key, va in zip(('16binary_search_by17', '11search_tree17'), case[3:], strict=True):
            check(obj[key]['symbol'] in [f[3] for f in total['fields']], 'search binding')
            compare_search(obj[key], va)
        row.update(flags=flags, objects=obj)
    check(rows[0]['objects']['16binary_search_by17']['placed'] != body(CASES[1][3]).hex(), 'key-width control')
    doc = dict(node=NODE, compiler=subprocess.check_output(FLAGS[:2]+['-V'], text=True).strip(),
               flags=FLAGS, source=sha(src), rows=rows)
    out = HERE/'comparison.json'
    encoded = (json.dumps(doc, indent=2, sort_keys=True)+'\n').encode()
    if sys.argv[1:] == ['--write']:
        out.write_bytes(encoded)
    check(out.read_bytes() == encoded, 'replay')
    print('PASS', NODE, 'two unmatched totals, four placed search helpers, no registration')


if __name__ == '__main__':
    main()
