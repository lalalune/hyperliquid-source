"""Static x86-64 node 115 par_extend placement and unwind comparison. Run from root."""
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import sys

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

sys.path.insert(0, 'tools')
from fde_extents import eh_frame_records, uleb

if not __debug__:
    raise SystemExit("assertions required")
base = 0x3d9bdf0
peer = 0x3d9e820
node = Path('artifacts/node/115/hl-node')
data = node.read_bytes()
digest = hashlib.sha256(data).hexdigest()
assert digest == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
print('node115', digest, 'capstone', cs.__version__, 'pyelftools', elftools.__version__)
elf = ELFFile(node.open('rb'))
_, frames = eh_frame_records(data)
fde = {r['start']: r for r in frames}
frame = fde[base]
assert frame['end'] == base + 862 and frame['fde'] == 0x12685b0
windows = json.loads(Path('research/catalogue/byte-coverage.json').read_bytes())['windows']
catalogue = {r['id']: r for r in windows if r['target'] == 'node115'}
del windows
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def read(va, size):
    off, = elf.address_offsets(va, size)
    return data[off:off + size]


def decode(start):
    end = fde[start]['end']
    ins = {i.address: i for i in md.disasm(read(start, end-start), start)}
    assert sum(i.size for i in ins.values()) == end-start
    for i in ins.values():
        if i.group(cs.CS_GRP_JUMP) and i.operands[0].type == cs.CS_OP_IMM:
            dest = i.operands[0].imm
            assert not start <= dest < end or dest in ins
    return ins


def rip(i):
    op, = [o for o in i.operands if o.type == cs.CS_OP_MEM and o.mem.base == cs.x86.X86_REG_RIP]
    return i.address + i.size + op.mem.disp


def show(i):
    print(f'{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}')


for start, site, dest in [(0x4479a20, 0x4479be8, 0x3c6df60), (0x3c6df60, 0x3c6df9e, base)]:
    i = decode(start)[site]
    assert i.mnemonic == 'call' and i.operands[0].imm == dest
    show(i)

# Bind placements without reading any field in the function under comparison.
def registered(key):
    row = catalogue['node115-' + key]
    va = row['start']
    assert row['end'] == fde[va]['end']
    assert hashlib.sha256(read(va, row['bytes'])).hexdigest() == row['target_body_sha256']
    return va


got = elf.get_section_by_name('.got')
dyn = elf.get_section_by_name('.dynsym')
slots = {}
for off, info, addend in struct.iter_unpack('<QQq', elf.get_section_by_name('.rela.dyn').data()):
    if got['sh_addr'] <= off < got['sh_addr'] + got['sh_size']:
        if info == 8:
            slots.setdefault(addend, []).append(off)
        elif info & 0xffffffff == 6:
            slots.setdefault(dyn.get_symbol(info >> 32).name, []).append(off)


def slot(target):
    addr, = slots[target]
    print('GOT', hex(addr), '->', hex(target) if isinstance(target, int) else target)
    return addr


plt = elf.get_section_by_name('.plt')
jump, = [r['r_offset'] for r in elf.get_section_by_name('.rela.plt').iter_relocations()
         if r['r_info_type'] == 7 and dyn.get_symbol(r['r_info_sym']).name == '_Unwind_Resume']
resume, = [i for i in md.disasm(plt.data(), plt['sh_addr'])
           if i.mnemonic == 'jmp' and i.operands[0].type == cs.CS_OP_MEM and rip(i) == jump]
show(resume)
p = decode(peer)
loc = rip(p[0x3d9e979])
show(p[0x3d9e979])
show(p[0x3d9e980])
bindings = {
    'WORKER_THREAD_STATE': (4, registered('rayon-5bbd780')),
    'global_registry': (9, slot(registered('vendor-5bbc210'))),
    'bridge_producer_consumer6helper': (4, registered('risk-deficit-scan-helper-3ebf2d0')),
    '.data.rel.ro.': (2, loc),
    'panic_const_add_overflow': (9, slot(registered('std-1681da0'))),
    '_rjem_sdallocx': (9, slot(registered('native-w3-tls-0320'))),
    'memcpy': (9, slot('memcpy')),
    'do_reserve_and_handle': (4, registered('coll-w12-43bd910')),
    'drop_in_place': (4, registered('rsc-3d85e60')),
    'linked_list': (4, registered('rayon-bridge-jobs-45921c0')),
    '_Unwind_Resume': (4, resume.address),
    'panic_in_cleanup': (9, slot(registered('std-1680cab'))),
}
assert rip(p[0x3d9e980]) == bindings['panic_const_add_overflow'][1]

build = Path('work/533build').resolve()
env = dict(os.environ, CARGO_TARGET_DIR=str(build), CARGO_BUILD_JOBS='2',
           RUSTFLAGS='-C save-temps -C symbol-mangling-version=v0')
print(subprocess.check_output(['rustc', '+1.95.0', '--version'], text=True).strip())
subprocess.run(['cargo', '+1.95.0', 'build', '-q', '--release', '--offline', '--locked',
                '--manifest-path', 'src/node115-risk-deficit-rows/Cargo.toml', '--bin', 'recon'],
               env=env, check=True)


def candidates():
    for path in (build / 'release/deps').glob('recon-*.rows-*.rows.*-cgu.*.rcgu.o.rcgu.o'):
        obj = ELFFile(path.open('rb'))
        for sec in obj.iter_sections():
            if sec.name.startswith('.text.') and 'par_extend' in sec.name and 'Deficit' in sec.name:
                yield obj, sec


(obj, code), = candidates()
raw = code.data()
print('par_extend ET_REL', raw.hex())
target = read(base, 862)
assert len(raw) == len(target)
ins = decode(base)
for addr in [0x3d9bec2, 0x3d9bec6, 0x3d9bec8, 0x3d9becf, 0x3d9bee2, 0x3d9bee5,
             0x3d9bfb0, 0x3d9c019, 0x3d9c028, 0x3d9c031, 0x3d9c0f3, 0x3d9c0ff, 0x3d9c104,
             0x3d9c109, 0x3d9c11f, 0x3d9c124, 0x3d9c129, 0x3d9c12c, 0x3d9c131, 0x3d9c133, 0x3d9c136, 0x3d9c13b,
             0x3d9c143, 0x3d9c148]:
    show(ins[addr])


def section_of(rel):
    sym = obj.get_section_by_name('.symtab').get_symbol(rel['r_info_sym'])
    return obj.get_section(sym['st_shndx'])


fields = {}
for r in obj.get_section_by_name('.rela' + code.name).iter_relocations():
    sym = obj.get_section_by_name('.symtab').get_symbol(r['r_info_sym'])
    name = sym.name or section_of(r).name
    key, = [k for k in bindings if k in name]
    kind, place = bindings[key]
    pos = r['r_offset']
    assert r['r_info_type'] == kind and r['r_addend'] == -4
    assert raw[pos:pos+4] == bytes(4)
    i, = [i for i in ins.values() if i.address + i.size == base + pos + 4]
    assert (i.imm_size if kind == 4 else i.disp_size) == 4
    if kind == 2:
        location = section_of(r)
    expected = place + r['r_addend'] - (base + pos)
    fields[pos] = struct.pack('<i', expected)
    print(f'+{pos:03x} type={kind} A=-4 {key} S={place:x} predicted={fields[pos].hex()} observed={target[pos:pos+4].hex()}')

covered = {n for pos in fields for n in range(pos, pos+4)}
assert len(fields) == 16 and len(covered) == 64
print('raw equal', sum(a == b for a, b in zip(raw, target)), 'of', len(raw))


def compare(body):
    assert all(body[n] == raw[n] for n in range(len(raw)) if n not in covered)
    assert all(body[pos:pos+4] == value for pos, value in fields.items())


compare(target)
print('798 non-field bytes and 16/16 placement equations pass')

# The precise Location pointer is not identifiable from the pathname alone.
lr, = obj.get_section_by_name('.rela' + location.name).iter_relocations()
assert (lr['r_offset'], lr['r_info_type']) == (0, 1)
line_info = location.data()
length, line, col = struct.unpack_from('<QII', line_info, 8)
path = section_of(lr).data()[lr['r_addend']:][:length]
file_va, = [a for off, info, a in struct.iter_unpack('<QQq', elf.get_section_by_name('.rela.dyn').data())
            if off == loc and info == 8]
size, ln, column = struct.unpack('<QII', read(loc+8, 16))
suffix = b'/library/core/src/iter/traits/accum.rs'
assert path.endswith(suffix) and read(file_va, size).endswith(suffix)
assert (line, col) == (ln, column) == (204, 1)
print(f'Location R_X86_64_64 A={lr["r_addend"]} target RELATIVE {loc:x}->{file_va:x}',
      suffix.decode(), ln, column, 'source path length', length, "target", size)

# Identify the FDE from both links, not a byte search for a similar LSDA.
rels = obj.get_section_by_name('.rela.eh_frame')
links = {r['r_offset']: section_of(r) for r in rels.iter_relocations()
         if r['r_info_type'] == 2 and r['r_addend'] == 0}
offset, = [k-8 for k, s in links.items() if s.name == code.name]
lsda = links[offset+17]
assert lsda.name == '.gcc_except_table.' + code.name[len('.text.'):]
eh = obj.get_section_by_name('.eh_frame').data()
size = 4 + struct.unpack_from('<I', eh, offset)[0]
src = eh[offset:offset+size]
dst = read(frame['fde'], size)
print('object FDE', src.hex(), 'PC32 +8 text +17 LSDA')
print('target FDE', dst.hex())
assert size == 156 and src[:4] == dst[:4] and src[12:17] == dst[12:17]
assert src[21:] == dst[21:]
print('identical CFI program incl padding', size-21)
table = lsda.data()
native = read(frame['lsda'], len(table))
print('object LSDA', table.hex())
print('target LSDA', hex(frame['lsda']), native.hex())
assert len(table) == 60 and table == native
assert table[:4] == bytes.fromhex('ff9b3501')

end = 5 + table[4]
pos = 5
routes = {}
while pos < end:
    values = []
    for _ in range(4):
        value, pos = uleb(table, pos, end)
        values.append(value)
    start, length, pad, action = values
    assert base+start in ins and (not pad or base+pad in ins)
    calls = [i.address for i in ins.values() if i.mnemonic == 'call'
             and start <= i.address-base < start+length]
    for site in calls:
        assert site not in routes
        routes[site] = (base+pad if pad else 0, action)
    print(f'LSDA [{start:x},{start+length:x}) pad={pad:x} action={action}',
          'calls', ' '.join(map(hex, calls)))

assert routes[0x3d9be89] == (0, 0)
assert routes[0x3d9becf] == routes[0x3d9c0ff] == (0x3d9c133, 0)
assert routes[0x3d9c028] == (0x3d9c109, 0)
assert 0x3d9c124 not in routes
print("0x3d9c124 outside call-site ranges")
for site in (0x3d9c12c, 0x3d9c13b):
    assert routes[site] == (0x3d9c148, 1)
assert ins[0x3d9c131].operands[0].imm == 0x3d9c140


def reject(label, original, n, check):
    bad = bytearray(original)
    bad[n] ^= 1
    try:
        check(bad)
    except AssertionError:
        print(f'rejected {label} +{n:x} xor 1')
        return
    raise AssertionError(label)


def check_table(candidate):
    assert candidate == table


reject('Location displacement', target, 0xdb, compare)
reject('carry branch', target, 0x3d9bec6-base, compare)
reject('row destructor call', target, 0x335, compare)
reject('append reserve LSDA landing pad', native, table.index(bytes.fromhex('9906')), check_table)
print('PASS')
