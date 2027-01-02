"""RE-001 #3906. Diagnose the whole history insert, without alignment credit. MIT."""
import io
import json
import struct
import sys
import tempfile
from pathlib import Path

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent.relative_to(Path.cwd())
sys.path[:0] = [str(HERE.parent / 'RE-001-node115-l1map-insert-cleanup'), 'tools']
import census as common
from fde_extents import eh_frame_records

START, END = 0x3cdba10, 0x3cdbf0f
SEARCH, TREE = 0x4555c40, 0x3709aa0
FREE = (9, '_rjem_sdallocx', 0x64df4a0)
DROP = (4, 'BTreeMap', 0x3932c30)
RESUME = (4, '_Unwind_Resume', 0x63f0a50)
ROLES = [(4, 'SpecFromIter', 0x3db01e0), DROP, (4, 'binary_search_by', SEARCH),
         (4, '9from_iter', 0x3888c10), DROP, (4, '10insert_mut', 0x454ac30),
         (4, 'vec_deque', 0x458b4f0), FREE, (4, '12insert_entry', TREE)]
ROLES += common.BOUNDS * 2 + [FREE, (4, 'snap..History', 0x3d10dd0), common.PANIC,
                             (4, 'snap..History', 0x3f41200), RESUME, common.PANIC]
TREE_ROLES = [(4, 'insert_recursing', 0x34bf110), (9, '_rjem_malloc', 0x64df480),
              (9, 'handle_alloc_error', 0x64df490), (2, 'anon.', 0x4585c0),
              (2, 'anon.', 0x6465080), (9, '5panic', 0x64df730),
              (4, 'snap..History', 0x34ae070), common.PANIC,
              (4, 'snap..History', 0x36df980), RESUME, common.PANIC]
SLOTS = {0x3cdba1a: ('sub', 'rsp, 0xd8', 'rsp, 0xf8'),
         0x3cdbda0: ('lea', 'rdi, [rsp + 0x10]', 'rdi, [rsp + 0xd8]'),
         0x3cdbdb7: ('cmp', 'qword ptr [rsp + 0x10], 0', 'qword ptr [rsp + 0xd8], 0'),
         0x3cdbdbf: ('mov', 'r14, qword ptr [rsp + 0x18]', 'r14, qword ptr [rsp + 0xe0]'),
         0x3cdbdc4: ('mov', 'rax, qword ptr [rsp + 0x20]', 'rax, qword ptr [rsp + 0xe8]'),
         0x3cdbdd9: ('add', 'rsp, 0xd8', 'rsp, 0xf8')}
MD = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
MD.detail = True


def build(out):
    out.mkdir()
    flags = ['rustc', '+1.95.0', '--edition=2024', '--target=x86_64-unknown-linux-gnu',
             '-Copt-level=3', '-Coverflow-checks=on', '--crate-name', 'snap',
             '--remap-path-prefix', str(HERE / '..' / common.MAP.name) + '=base', HERE / 'history.rs']
    common.run(flags + ['-Clto=thin', '-Ccodegen-units=256', '--crate-type=cdylib',
                        '-Csave-temps', '--out-dir', out])
    if out.name == 'first':
        common.run(flags + ['--test', '-o', out / 'tests'])
        common.run([out / 'tests', '--test-threads=1'])
    defs = {}
    for path in sorted(out.glob('snap.snap.*.rcgu.o')):
        obj = ELFFile(io.BytesIO(path.read_bytes()))
        for sym in obj.get_section_by_name('.symtab').iter_symbols():
            if sym['st_size'] and isinstance(sym['st_shndx'], int):
                defs[sym.name] = obj, sym, obj.get_section(sym['st_shndx'])
    return defs


def landing_pads(src, dst, mapping):
    def rows(blob):
        if not (blob[:5] == bytes.fromhex('ff9b450140')):
            raise AssertionError()
        stream = io.BytesIO(blob[5:69])

        def number():
            value = 0
            for shift in range(0, 35, 7):
                byte, = stream.read(1)
                value |= (byte & 127) << shift
                if byte < 128:
                    return value
            raise ValueError('invalid ULEB')

        while stream.tell() < 64:
            start, size, pad, action = [number() for _ in range(4)]
            yield start, start + size, pad, action

    if not (len(src) == len(dst) == 76 and src[69:] == dst[69:]):
        raise AssertionError()
    table = list(rows(src))
    if not ([(mapping[i], mapping[j], mapping[p] if p else 0, k)
            for i, j, p, k in table] == list(rows(dst))):
        raise AssertionError()
    return len(table)


def compare(code, target, fields):
    # Both full streams. No bytes are inserted, deleted or moved.
    left, right = list(MD.disasm(code, 0)), list(MD.disasm(target, START))
    if not (left[-1].address + left[-1].size == len(code) == 1291):
        raise AssertionError()
    if not (right[-1].address + right[-1].size == END):
        raise AssertionError()
    pairs = list(zip(left, right, strict=True))
    offsets = {x.address: y.address - START for x, y in pairs}
    offsets[len(code)] = len(target)
    relocations = {f['offset']: d for f, (_, _, d) in zip(fields, ROLES, strict=True)}
    slots, jumps, edges = {}, [], []
    for x, y in pairs:
        if not (x.mnemonic == y.mnemonic):
            raise AssertionError()
        field = x.address + x.size - 4
        if y.address in SLOTS:
            if not ((x.mnemonic, y.op_str, x.op_str) == SLOTS[y.address]):
                raise AssertionError()
            slots[hex(y.address)] = [y.bytes.hex(), x.bytes.hex()]
        elif field in relocations and x.size >= 5:
            if not (x.bytes[:-4] == y.bytes[:-4] and x.bytes[-4:] == bytes(4)):
                raise AssertionError()
            dest = y.address + y.size + struct.unpack('<i', y.bytes[-4:])[0]
            if not (dest == relocations.pop(field)):
                raise AssertionError()
            edges.append((hex(y.address), hex(dest)))
        elif x.group(cs.CS_GRP_JUMP):
            if not (x.bytes[:-x.imm_size] == y.bytes[:-y.imm_size]):
                raise AssertionError()
            if not (offsets[x.operands[0].imm] == y.operands[0].imm - START):
                raise AssertionError()
            jumps.append((hex(y.address), hex(y.operands[0].imm)))
        else:
            if not (x.bytes == y.bytes):
                raise AssertionError(hex(y.address))
    if not (not relocations and len(slots) == len(SLOTS) and len(offsets) == 298):
        raise AssertionError()
    return offsets, slots, jumps, edges


def check(defs, read, frames):
    name, = [k for k in defs if 'L1Map$LT$K$C$V$GT$6insert17' in k]
    obj, sym, sec = defs[name]
    code, target = sec.data(), read(START, END - START)
    if not (sym['st_value'] == 0 and sym['st_size'] == len(code)):
        raise AssertionError()
    fields, names = common.extract(obj, sec, ROLES, read, defs)
    offsets, slots, jumps, edges = compare(code, target, fields)
    lsda = obj.get_section_by_name('.gcc_except_table.' + name).data()
    original = read(frames[START]['lsda'], 76)
    count = landing_pads(lsda, original, offsets)
    corrupt = bytearray(original)
    corrupt[6] ^= 1
    try:
        landing_pads(lsda, corrupt, offsets)
    except AssertionError:
        pass
    else:
        raise AssertionError('accepted a changed unwind region')
    controls = []
    for va in [START, 0x3cdbabe + 1, 0x3cdbda0 + 4, 0x3cdbdbd + 1, END - 1]:
        bad = bytearray(target)
        bad[va - START] ^= 1
        try:
            compare(code, bad, fields)
        except (AssertionError, KeyError, ValueError):
            controls.append(hex(va))
    if not (len(controls) == 5):
        raise AssertionError()
    helpers = {}
    for (kind, role, va), key in zip(ROLES, names, strict=True):
        if kind != 4 or va == 0x63f0a50:
            continue
        unit, symbol, section = defs[key.removeprefix('.text.')]
        if not (symbol['st_value'] == 0 and symbol['st_size'] == section.data_size):
            raise AssertionError()
        size = frames[va]['end'] - va
        status = dict(source=section.data_size, target=size)
        if va in (SEARCH, TREE):
            a, b = section.data(), read(va, size)
            masks, refs = [], []
            if va == TREE:
                relocs = unit.get_section_by_name('.rela' + section.name)
                for r, (k, label, dest) in zip(relocs.iter_relocations(), TREE_ROLES, strict=True):
                    sym = unit.get_section_by_name('.symtab').get_symbol(r['r_info_sym'])
                    if not (label in sym.name and (r['r_info_type'], r['r_addend']) == (k, -4)):
                        raise AssertionError()
                    masks.append(dict(offset=r['r_offset']))
                    refs.append((r['r_offset'], sym.name, hex(dest)))
            if not (common.equal(va, b, a, masks, [d for _, _, d in TREE_ROLES] if va == TREE else [])):
                raise AssertionError()
            status.update(raw=sum(i == j for i, j in zip(a, b)), refs=refs,
                          source_hash=common.sha(a), target_hash=common.sha(b))
        helpers[hex(va)] = status
    return dict(symbol=name, source=code.hex(), target=target.hex(), fields=fields, names=names,
                slots=slots, branches=jumps, edges=edges, instructions=len(offsets)-1, controls=controls,
                lsda=lsda.hex(), original=original.hex(), call_site_rows=count, helpers=helpers)


def main():
    image = Path('artifacts/node/115/hl-node').read_bytes()
    if not (common.sha(image) == common.SHA == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'):
        raise AssertionError()
    for path in [HERE / 'history.rs', common.MAP / 'src/l1_map/mod.rs', common.MAP / 'src/l1_map/entry.rs',
                 common.BASE / 'jem.rs', Path(common.__file__).resolve().relative_to(Path.cwd())]:
        print(path, common.sha(path.read_bytes()))
    print('RE-001 #3906 node #115', common.SHA, 'Python', sys.version.split()[0],
          'capstone', cs.__version__, 'pyelftools', elftools.__version__, flush=True)
    common.run(['rustc', '+1.95.0', '-Vv'])
    elf = ELFFile(io.BytesIO(image))
    frames = {f['start']: f for f in eh_frame_records(image)[1]}
    frame = frames[START]
    text = elf.get_section_by_name('.text')
    if not (text['sh_addr'] <= START < END == frame['end'] <= text['sh_addr'] + text.data_size):
        raise AssertionError()

    def read(va, n):
        off, = elf.address_offsets(va, n)
        return image[off:off+n]

    dyn = {r['r_offset']: r for r in elf.get_section_by_name('.rela.dyn').iter_relocations()}
    for slot, dest in [(0x647dc88, 0x4402cd), (0x64df4a0, 0x635de30),
                       (0x64df770, 0x1680bd0), (0x64df4c0, 0x1680cab)]:
        r = dyn[slot]
        if not ((r['r_info_type'], r['r_info_sym'], r['r_addend']) == (8, 0, dest)):
            raise AssertionError()
        print('RELATIVE', hex(slot), hex(dest))
    site = 0x420baff
    if not (frames[0x420b9c0]['end'] >= site + 5):
        raise AssertionError()
    inst = list(MD.disasm(read(0x420b9c0, site+5-0x420b9c0), 0x420b9c0))[-1]
    if not (inst.address == site and inst.mnemonic == 'call' and inst.operands[0].imm == START):
        raise AssertionError()
    print('caller', hex(site), inst.bytes.hex(), '->', hex(START), frame)
    with tempfile.TemporaryDirectory(dir='work') as tmp:
        first, second = [check(build(Path(tmp) / n), read, frames) for n in ['first', 'second']]
    if not (first == second):
        raise AssertionError()
    data = json.dumps(dict(sha256=common.SHA, frame=frame, **first), indent=2) + '\n'
    path = HERE / 'comparison.json'
    if '--write' in sys.argv:
        path.write_text(data)
    if not (data == path.read_text()):
        raise AssertionError()
    print('two builds agree', common.sha(data.encode()), '1291 vs 1279, no aligned comparison')
    for k in ['instructions', 'slots', 'call_site_rows', 'controls']:
        print(k, first[k])
    for address, result in first['helpers'].items():
        print(address, result['source'], result['target'], 'raw', result.get('raw', 'unmeasured'))


if __name__ == '__main__':
    if not __debug__:
        raise SystemExit('assertions required')
    main()
