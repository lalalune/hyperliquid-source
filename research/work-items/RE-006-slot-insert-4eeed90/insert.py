"""Compare #115 order-slot insertion, including the unmatched growth block."""
from pathlib import Path
import json
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, 'research/work-items/RE-006-slot-map-4e37a10')
import verify as slots

v, level, check, sha = slots.v, slots.level, slots.check, slots.sha
VA = 0x4eeed90
LOC = {(1677, 29): 0x649ed78, (59, 35): 0x649e948, (88, 9): 0x649eb08,
       (89, 9): 0x649eb20, (344, 56): 0x649e990, (1606, 18): 0x649ed48,
       (2312, 9): 0x649ed18, (2444, 22): 0x649ec40, (2314, 9): 0x649ed30,
       (1252, 9): 0x649e8e8, (527, 19): 0x649e978}
GROW = {'17try_reserve_exact17': (4, 0x5963980, 138),
        '13reserve_exact17': (4, 0x5963800, 128),
        '8grow_one17': (9, 0x64e6258, 100),
        '14reserve_rehash17': (9, 0x64e6260, 1953)}
GOT = {0x64e6258: 0x43bbf00, 0x64e6260: 0x3ed9150}


def build():
    with tempfile.TemporaryDirectory(dir='work') as tmp:
        out = Path(tmp)
        rust = ['rustc', '+1.95.0', '--edition=2021', '-Awarnings', '-O', '-Coverflow-checks=yes',
                '-Ccodegen-units=1', '--crate-type=rlib', '-L', tmp, '--out-dir', tmp]
        for name, path in slots.LIBS.items():
            alias = 'indexmap' if name == 'indexmap' else path.name
            args = ['--crate-name', name, f'--remap-path-prefix={path}={slots.VENDOR}{alias}']
            if name == 'indexmap':
                args += ['--cfg', 'feature="std"', '--extern', 'equivalent',
                         '--extern', f'hashbrown={out}/libhashbrown.rlib']
            subprocess.run(rust + args + [path/'src/lib.rs'], check=True)
        (out/'insert.rs').write_bytes((HERE/'insert.rs').read_bytes())
        subprocess.run(rust + ['--extern', 'indexmap', '--emit=obj', '-Cllvm-args=-inline-threshold=50',
                               f'--remap-path-prefix={tmp}=probe', out/'insert.rs'], check=True)
        with (out/'insert.o').open('rb') as stream:
            elf = v.ELFFile(stream)
            st = elf.get_section_by_name('.symtab')
            fn, = [s for s in st.iter_symbols() if '3put17' in s.name]
            n = fn['st_shndx']
            text = elf.get_section(n)
            check(text.name == '.text.'+fn.name and not fn['st_value']
                  and fn['st_size'] == text.data_size, 'put extent')
            fields = []
            for rel in elf.get_section_by_name('.rela'+text.name).iter_relocations():
                s = st.get_symbol(rel['r_info_sym'])
                k = rel['r_info_type']
                check(rel['r_addend'] == -4 and not s['st_value'], 'operand')
                f = dict(offset=rel['r_offset'], kind=k, addend=-4,
                         symbol=s.name or elf.get_section(s['st_shndx']).name)
                if k == 2:
                    sec = elf.get_section(s['st_shndx'])
                    f['data'] = sec.data().hex()
                    link, = elf.get_section_by_name('.rela'+sec.name).iter_relocations()
                    check((link['r_info_type'], link['r_offset']) == (1, 0), 'path relocation')
                    path = st.get_symbol(link['r_info_sym'])
                    start = path['st_value']+link['r_addend']
                    size, = struct.unpack_from('<Q', sec.data(), 8)
                    f['path'] = elf.get_section(path['st_shndx']).data()[start:start+size].decode()
                elif any(key in f['symbol'] for key in GROW):
                    f['helper_size'] = elf.get_section(s['st_shndx']).data_size
                fields.append(f)
            ref, = [r for r in elf.get_section_by_name('.rela.eh_frame').iter_relocations()
                    if st.get_symbol(r['r_info_sym'])['st_shndx'] == n]
            check(ref['r_info_type'] == 2 and not ref['r_addend'], 'frame relocation')
            pos = ref['r_offset']-8
            frames = elf.get_section_by_name('.eh_frame').data()
            cie = pos+4-level.word(frames, pos+4)
            return dict(symbol=fn.name, body=text.data().hex(), fields=fields,
                        frame=level.record(frames, pos).hex(), cie=level.record(frames, cie).hex())


def resolve(f, rel):
    k = f['kind']
    if k == 2:
        raw = bytes.fromhex(f['data'])
        ptr, size, line, col = struct.unpack('<QQII', raw)
        loc = LOC[line, col]
        check(not ptr and v.data('.data.rel.ro', loc, 24) == raw
              and v.data('.rodata', rel[loc], size) == f['path'].encode(), 'Location')
        return loc, rel[loc]
    if 'helper_size' in f:
        (kind, dest, size), = [triple for name, triple in GROW.items() if name in f['symbol']]
        check(k == kind, 'call relocation')
        addr = dest if k == 4 else GOT[dest]
        check((k == 4 or rel[dest] == addr) and v.fde(addr)[0] == size, 'growth binding')
        return dest, addr
    check(k == 9, 'panic GOT')
    return slots.resolve('position', f, rel)


# Offset correspondence only. The growth block is after ret in the object.
# Neither body is permuted and the backward jump has no target counterpart.
def mapped(i):
    if i <= 0x24d:
        return i
    if 0x253 <= i < 0x2d3:
        return i+17
    if 0x2d3 <= i < 0x2e8:
        return i-0x84
    if 0x2ed <= i < 948:
        return i-9
    raise ValueError('unmapped offset')


def place(obj, rel):
    b = bytearray.fromhex(obj['body'])
    for f in obj['fields']:
        i = f['offset']
        dest, target = resolve(f, rel)
        check(f['addend'] == -4 and b[i:i+4] == bytes(4), 'field')
        struct.pack_into('<i', b, i, dest-4-VA-i)
        print(hex(i), '->', hex(mapped(i)), 'type', f['kind'], 'S', hex(dest),
              'endpoint', hex(target), f['symbol'], f.get('helper_size', f.get('path', 'panic')))
    return bytes(b)


def compare(code, target, offsets):
    check(len(code) == 948 and len(target) == 939, 'length')
    src = {i.address: i for i in v.md.disasm(code, 0)}
    dst = {i.address: i for i in v.md.disasm(target, 0)}
    check(len(src) == 229 and len(dst) == 228 and sum(i.size for i in src.values()) == 948
          and sum(i.size for i in dst.values()) == 939, 'decode')
    check({mapped(i) for i in src if i != 0x2e8} == dst.keys(), 'bijection')
    seen, branches = set(), []
    for off, x in src.items():
        if off == 0x2e8:
            check(x.bytes[:1] == b'\xe9' and x.size == 5 and x.operands[0].imm == 0x253
                  and mapped(off-3)+3 == mapped(0x253), 'rejoin')
            continue
        y = dst[mapped(off)]
        if off == 0x24d:
            check(x.bytes[:2] == b'\x0f\x84' and y.bytes[:1] == b'\x75'
                  and mapped(x.operands[0].imm) == y.address+y.size
                  and mapped(off+x.size) == y.operands[0].imm, 'inversion')
        elif x.mnemonic.startswith('j'):
            check(x.imm_size in (1, 4) and x.imm_size == y.imm_size
                  and x.bytes[:-x.imm_size] == y.bytes[:-y.imm_size]
                  and x.operands[0].imm in src and y.operands[0].imm in dst
                  and mapped(x.operands[0].imm) == y.operands[0].imm, 'branch')
            branches.append((off, x.operands[0].imm))
        elif off+x.size-4 in offsets:
            seen.add(off+x.size-4)
            check(x.bytes[:-4] == y.bytes[:-4] and x.size == y.size
                  and (x.disp_size == 4 or (x.mnemonic == 'call' and x.imm_size == 4))
                  and off+struct.unpack('<i', x.bytes[-4:])[0]
                  == y.address+struct.unpack('<i', y.bytes[-4:])[0], 'binding')
        else:
            check(x.bytes == y.bytes, 'instruction')
        if x.mnemonic not in ('jmp', 'ret') and off+x.size < len(code):
            fall = off+x.size
            if fall == 0x2e8:
                fall = 0x253
            if off != 0x24d:
                check(mapped(fall) == y.address+y.size, 'fallthrough')
    check(seen == offsets and len(seen) == 26, 'relocations')
    return branches


def unwind(obj):
    p = v.index[VA]
    frame = bytes.fromhex(obj['frame'])
    target = v.data('.eh_frame', p, 76)
    cie = p+4-level.word(target, 4)
    check(bytes.fromhex(obj['cie']) == v.data('.eh_frame', cie, 24), 'CIE')
    check(len(frame) == 76 and level.word(target, 0) == level.word(frame, 0) == 72
          and frame[8:12] == bytes(4) and level.word(frame, 12) == 948
          and level.word(target, 12) == 939 and frame[16:51] == target[16:51]
          and frame[50] == 3 and frame[51:53] == b'\xba\x02'
          and target[51:53] == b'\xcb\x02' and frame[53:] == target[53:], 'CFI')
    return hex(cie), hex(p), target.hex()


def verify(obj):
    check(v.fde(VA) == (939, None), 'target extent')
    target = v.data('.text', VA, 939)
    rel = {a: d for a, i, d in struct.iter_unpack('<QQq', v.section('.rela.dyn').data()) if i == 8}
    code = level.code(VA)
    missed = set(code) - v.reachable(VA, code, [0])
    check(all(code[k].mnemonic == 'nop' for k in missed), 'unreachable')
    print('target', hex(VA), hex(VA+939), sha(target), 'unreachable NOPs', sorted(missed))
    catalog = Path('research/catalogue/byte-coverage.json')
    windows = {w['start']: w for w in json.loads(catalog.read_bytes())['windows']}
    for k, slot, size in GROW.values():
        addr = slot if k == 4 else GOT[slot]
        w = windows[addr]
        digest = sha(v.data('.text', addr, size))
        check(w['target_body_sha256'] == digest and w['raw_equal_bytes'] == w['bytes'] == size,
              'independent helper window')
        print('separate comparison', hex(addr), size, digest)
    raw = bytes.fromhex(obj['body'])
    placed = place(obj, rel)
    offsets = {f['offset'] for f in obj['fields']}
    print('same-offset comparisons on common prefix, plus 9 excess object bytes')
    for name, b in [('raw', raw), ('placed', placed)]:
        diff = [i for i, (x, y) in enumerate(zip(b, target)) if x != y]
        print(name, sha(b), len(b), len(diff), 'mismatches', diff)
        v.reject('extent', lambda: level.compare(VA, b, []))
    print('CIE FDE target frame', *unwind(obj))
    print('ordinary branches (object offsets)', compare(placed, target, offsets))
    # Each changed candidate must independently fail the instruction comparison.
    for i in range(len(placed)):
        bad = bytearray(placed)
        bad[i] ^= 1
        try:
            compare(bytes(bad), target, offsets)
        except ValueError:
            continue
        raise ValueError(f'accepted mutation {i}')
    for code in [placed[:-1], placed[:939]]:
        v.reject('length', lambda: compare(code, target, offsets))
    for slot in GOT:
        v.reject('growth binding', lambda: resolve(
            next(f for f in obj['fields'] if 'helper_size' in f and resolve(f, rel)[0] == slot),
            rel | {slot: 0}))
    for loc in LOC.values():
        f, = [f for f in obj['fields'] if f['kind'] == 2 and resolve(f, rel)[0] == loc]
        v.reject('Location', lambda: resolve(dict(f, path='X'+f['path'][1:]), rel))
    corrupt = bytearray.fromhex(obj['frame'])
    corrupt[51] ^= 1
    v.reject('CFI', lambda: unwind(dict(obj, frame=corrupt.hex())))
    print('rejected 948 one-bit changes, two truncations, two growth slots, eleven paths, one CFI')
    print('228 mapped instructions, one additional jump. No byte match or registration.')


if __name__ == '__main__':
    v.image = Path(level.TARGET).read_bytes()
    check(sha(v.image) == v.SHA, 'node digest')
    print('RE-006 #3915', v.SHA, 'capstone', v.cs.__version__, 'pyelftools', v.elftools.__version__)
    print(subprocess.check_output(['rustc', '+1.95.0', '-V'], text=True).strip())
    for path in [HERE/'insert.rs', *(slots.LIBS.values())]:
        files = [path] if path.is_file() else sorted((path/'src').rglob('*.rs'))
        print(path.name, len(files), sha(b''.join(f.read_bytes() for f in files)))
    obj = build()
    check(obj == build(), 'unstable build')
    print(json.dumps(obj, sort_keys=True))
    with Path(level.TARGET).open('rb') as stream:
        v.elf = v.ELFFile(stream)
        v.index = v.unwind_index()
        verify(obj)
