"""Static Unix Thread::new object replay. Run from checkout root."""
import io
import json
import struct
from hashlib import sha256
from pathlib import Path
from subprocess import check_output

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise SystemExit("Assertions required")
BASE = 0x5c87b50
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
COMMIT = '59807616e1fa2540724bfbac14d7976d7e4a3860'
ROOT = Path('research/work-items')
node = Path('artifacts/node/115/hl-node')
raw = node.read_bytes()
assert sha256(raw).hexdigest() == SHA
elf = ELFFile(io.BytesIO(raw))
inventory = json.loads((ROOT/'RE-002-node115-vendor-inventory/inventory.json').read_text())
prov = json.loads((ROOT/'RE-002-build-provenance/provenance-115.json').read_text())
assert inventory['target']['sha256'] == SHA and SHA in str(prov)
assert not any(x['directory'] in ('std', 'rust-std') for k in ('vendored', 'forks')
               for x in inventory[k])
compiler = 'rustc version ' + inventory['rustc']
assert compiler in str(prov) and compiler.encode() in elf.get_section_by_name('.comment').data()
version = check_output(['rustc', '+1.95.0', '-Vv']).decode()
assert COMMIT in version and 'host: x86_64-unknown-linux-gnu' in version
libdir = Path(check_output(['rustc', '+1.95.0', '--print', 'target-libdir']).decode().strip())
lib = libdir/'libstd-d1237ef7159db0a2.rlib'
digest = sha256(lib.read_bytes()).hexdigest()
assert digest == '2f4c8945547a8487dd6a5bf38cd94167a3566876006b9abda7544ba9825b9a95'
member = 'std-d1237ef7159db0a2.std.e28293b1aa0f68bd-cgu.0.rcgu.o'
obj = ELFFile(io.BytesIO(check_output(['ar', 'p', lib, member])))
symtab = obj.get_section_by_name('.symtab')
print('node115', SHA, compiler, 'capstone', cs.__version__, 'elftools', elftools.__version__)
print(lib.name, digest, member)
segments = [s for s in elf.iter_segments() if s['p_type'] == 'PT_LOAD']


def read(va, size):
    seg, = [s for s in segments if s['p_vaddr'] <= va and
            va + size <= s['p_vaddr'] + s['p_filesz']]
    pos = va - seg['p_vaddr'] + seg['p_offset']
    return raw[pos:pos+size]


# Both indexed CIEs encode pcrel sdata4 initial locations.
windows = {w['start']: w for w in json.loads(Path(
    'research/catalogue/byte-coverage.json').read_bytes())['windows']
           if w['start'] in (BASE, 0x5c73c40, 0x5c73e20, 0x5ca44a0, 0x1680cab, 0x5c754da)}
for line in Path('work/index/node-115-fde.tsv').read_text().splitlines()[1:]:
    start, end, size, _, fv, cv, *_ = line.split('\t')
    va = int(start, 16)
    if va not in windows:
        continue
    fde = int(fv, 16)
    length, back, delta, extent = struct.unpack('<IIiI', read(fde, 16))
    assert length >= 12 and fde+4-back == int(cv, 16)
    assert fde+8+delta == va and extent == int(size) == int(end, 16)-va
    w = windows[va]
    assert extent == w['bytes'] and sha256(read(va, extent)).hexdigest() == w['target_body_sha256']
    w['fde'] = fde
    print('FDE', fv, start, extent, w['id'])
assert len(windows) == 6 and all('fde' in w for w in windows.values())

# Fixed candidate link layout. Never derive replacement displacements from target instructions.
got = {'pthread_attr_init': 0x64ec828, 'pthread_attr_setstacksize': 0x64ec830,
       'pthread_create': 0x64ec838, 'pthread_attr_destroy': 0x64ec5a0,
       'sysconf': 0x64ebff0, 'dlsym': 0x64ec840}
helpers = {'assert_failedllE': (0x64e11f0, 0x5c754da),
           'panic_in_cleanup': (0x64df4c0, 0x1680cab),
           'ThreadInit': (None, 0x5c73c40), 'Thread3new0': (None, 0x5c73e20),
           'thread_start': (None, 0x5ca44a0)}
data = {'103': 0x459e6c, '236': 0x459e2c, '566': 0x444428,
        '104': 0x64c3128, '238': 0x64c3500, '239': 0x64c3518, '240': 0x64c3530}
dynamic = {}
for line in check_output(['readelf', '-Wr', node]).decode().splitlines():
    cols = line.split()
    if len(cols) >= 4 and cols[2].startswith('R_X86_64_'):
        dynamic[int(cols[0], 16)] = cols[2:]
for name, slot in got.items():
    ver = '2.34' if name in ('pthread_create', 'pthread_attr_setstacksize', 'dlsym') else '2.2.5'
    assert dynamic[slot][0] == 'R_X86_64_GLOB_DAT'
    assert dynamic[slot][2:] == [name+'@GLIBC_'+ver, '+', '0']
    print(hex(slot), dynamic[slot][2])
plt = 0x63f0a50
assert read(plt, 2) == b'\xff\x25'
jump = plt + 6 + struct.unpack('<i', read(plt+2, 4))[0]
assert dynamic[jump][0] == 'R_X86_64_JUMP_SLOT' and dynamic[jump][2] == '_Unwind_Resume@GCC_3.0'
print('PLT', hex(plt), hex(jump), dynamic[jump][2])


def relative(slot):
    kind, addr = dynamic[slot]
    assert kind == 'R_X86_64_RELATIVE'
    return int(addr, 16)


def source(sym):
    sec = obj.get_section(sym['st_shndx'])
    p = sym['st_value']
    return sec, sec.data()[p:p+(sym['st_size'] or sec.data_size)]


def resolve(sym):
    name = sym.name or obj.get_section(sym['st_shndx']).name
    if name in got:
        return got[name], name
    if name == '_Unwind_Resume':
        return plt, name
    for key, (slot, addr) in helpers.items():
        if key in name:
            # The catalogue truncates the ThreadInit label.
            symbol = name.removeprefix('.text.')
            assert symbol[:88] in windows[addr]['label']
            if slot:
                assert relative(slot) == addr
            if key == 'thread_start':
                print('thread_start extent mismatch: published', len(source(sym)[1]),
                      'target', windows[addr]['bytes'])
                assert len(source(sym)[1]) == 489 and windows[addr]['bytes'] == 509
            return slot or addr, key+'->'+hex(addr)
    sec, blob = source(sym)
    if 'min_stack_size5DLSYM' in name:
        assert blob == read(0x64feda0, 8) == struct.pack('<Q', 1)
        assert 0x64feda0 not in dynamic
        return 0x64feda0, 'min_stack_size cache'
    addr = data[name.split('.')[-1]]
    assert blob == read(addr, len(blob))
    if name.startswith('.data.rel.ro'):
        r, = obj.get_section_by_name('.rela'+sec.name).iter_relocations()
        assert r['r_offset'] == 0 and r['r_info_type'] == 1
        ref = source(symtab.get_symbol(r['r_info_sym']))[1]
        offset = r['r_addend']
        count, a, b = struct.unpack('<QII', blob[8:])
        string = ref[offset:offset+count]
        assert string == read(relative(addr), count)
        assert string in (b'invalid stack size', f'/rustc/{COMMIT}/library/std/src/sys/thread/unix.rs'.encode())
        return addr, f'{string.decode()} {a},{b}'
    return addr, repr(blob)


section = '.text._RNvMs0_NtNtNtCsjrHSEGnQ3l9_3std3sys6thread4unixNtB5_6Thread3new'
original = obj.get_section_by_name(section).data()
body = read(BASE, 507)
assert len(original) == len(body)
linked = bytearray(original)
decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
decoder.detail = True
insns = list(decoder.disasm(body, BASE))
starts = {i.address for i in insns}
assert sum(i.size for i in insns) == len(body)
fields = set()
branches = []
for i in insns:
    if i.group(cs.CS_GRP_JUMP):
        assert i.operands[0].type == cs.CS_OP_IMM and i.operands[0].imm in starts
        branches.append(f'{i.address-BASE:x}->{i.operands[0].imm-BASE:x}')
    if i.disp_size == 4 and any(o.type == cs.CS_OP_MEM and o.mem.base == cs.x86.X86_REG_RIP
                                for o in i.operands):
        fields.add(i.address-BASE+i.disp_offset)
    if i.mnemonic == 'call' and i.imm_size == 4:
        fields.add(i.address-BASE+i.imm_offset)
print('instructions', len(insns), 'branches', *branches)
relocs = obj.get_section_by_name('.rela'+section)
assert relocs.num_relocations() == len(fields) == 31
for r in relocs.iter_relocations():
    off, kind = r['r_offset'], r['r_info_type']
    assert kind in (2, 4, 9) and r['r_addend'] == -4
    fields.remove(off)
    dest, label = resolve(symtab.get_symbol(r['r_info_sym']))
    struct.pack_into('<i', linked, off, dest + r['r_addend'] - (BASE + off))
    print(f'+{off:03x}', {2:'PC32', 4:'PLT32', 9:'GOTPCREL'}[kind], hex(dest), label)
assert not fields
diff = [i for i, (x, y) in enumerate(zip(original, body)) if x != y]
assert len(diff) == windows[BASE]['bytes'] - windows[BASE]['raw_equal_bytes'] == 102
masked = {o + k for r in relocs.iter_relocations() for o in [r['r_offset']] for k in range(4)}
assert [i for i in diff if i not in masked] == windows[BASE]['non_relocation_difference_offsets']


def compare(candidate):
    if linked != candidate:
        raise ValueError('linked body differs')


compare(body)
print('405/507 raw, linked 507/507', sha256(linked).hexdigest())
for offset, mask in ((0x84, 1), (0xdd, 8)):
    corrupt = bytearray(body)
    corrupt[offset] ^= mask
    if offset == 0xdd:
        # Redirect pthread_create to the adjacent valid dlsym GOT entry.
        slot = BASE + offset + 4 + struct.unpack_from('<i', corrupt, offset)[0]
        assert slot == got['dlsym']
    try:
        compare(corrupt)
    except ValueError:
        print('rejected target bit flip', hex(BASE+offset), hex(mask))
    else:
        raise AssertionError('accepted corruption')
