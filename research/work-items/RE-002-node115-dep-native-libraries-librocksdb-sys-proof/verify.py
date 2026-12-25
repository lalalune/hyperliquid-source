"""Static, offline RE-002 iterator release comparison. Run from checkout root."""
import hashlib
import io
import json
import struct
import subprocess
import tempfile
import tomllib
from pathlib import Path

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ITEMS = HERE.parent
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
DROP, SCAN = 0x26ac0f0, 0x2698000
HELPERS = {'rocksdb_iter_destroy': 0x5d347e0, 'rocksdb_readoptions_destroy': 0x5d34d20,
           '_rjem_sdallocx': 0x635de30}
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def require(ok, why):
    if not ok:
        raise ValueError(why)


def reject(test, reason):
    try:
        test()
    except ValueError as e:
        if str(e) == reason:
            print('rejected', reason)
            return
        raise
    raise ValueError('control accepted')


def sha(b):
    return hashlib.sha256(b).hexdigest()


def load(path):
    return json.loads((ITEMS / path).read_text())


def i32(b, off):
    return struct.unpack_from('<i', b, off)[0]


def build(level):
    with tempfile.TemporaryDirectory(dir='work') as tmp:
        out = Path(tmp) / 'model.o'
        subprocess.run(['rustc', '+1.95.0', '--crate-type=lib', f'-Copt-level={level}',
                        '--emit=obj', HERE / 'drop.rs', '-o', out], check=True)
        obj = ELFFile(io.BytesIO(out.read_bytes()))
    code = obj.get_section_by_name('.text.release').data()
    print('opt', level, 'release', len(code), code.hex())
    rel = obj.get_section_by_name('.rela.text.release')
    sym = obj.get_section(rel['sh_link'])
    fields = []
    for r in rel.iter_relocations():
        name = sym.get_symbol(r['r_info_sym']).name
        require((r['r_info_type'], r['r_addend']) == (9, -4), 'GOTPCREL')
        fields.append((r['r_offset'], name))
    print('R_X86_64_GOTPCREL A=-4', fields)
    return obj, code, fields


data = Path('artifacts/node/115/hl-node').read_bytes()
require(sha(data) == SHA, 'node digest')
elf = ELFFile(io.BytesIO(data))
print('node115', SHA, 'capstone', cs.__version__, 'pyelftools', elftools.__version__)
print(subprocess.check_output(['rustc', '+1.95.0', '-V'], text=True).strip())
inv = load('RE-002-node115-vendor-inventory/inventory.json')
prov = load('RE-002-build-provenance/provenance-115.json')
require(inv['target']['sha256'] == prov['sha256'] == SHA, 'provenance')
vendor, = [v for v in inv['vendored'] if v['directory'] == 'rocksdb']
fact, = [v for v in prov['facts'] if v['key'] == 'crate.z_vendor_dir'
         and v['value']['dir'] == 'rocksdb']
marker = b'z_vendor/rocksdb/'
require(data.index(marker) == int(fact['evidence']['file_offset'], 16)
        and data.count(marker) == fact['evidence']['occurrences'] == 3
        and vendor['version_in_path'] is fact['value']['version_in_path'] is None
        and all(marker + f.encode() in data for f in vendor['source_files']), 'paths')
lock = ITEMS / 'RE-002-node115-native-libs-wave2-census/rocksdb0210/Cargo.lock'
pkg, = [p for p in tomllib.loads(lock.read_text())['package'] if p['name'] == 'librocksdb-sys']
require(pkg['checksum'] == 'd3386f101bcb4bd252d8e9d2fb41ec3b0862a15a62b478c355b2982efa469e3e',
        'probe lock')
print('vendor', vendor['source_files'], 'probe', pkg['version'], pkg['checksum'])
_, other, _ = build(3)
obj, raw, fields = build(2)
prior = load('RE-009-node115-native-block-reads/pre-linkage.json')
record, = [r for r in prior['records'] if r['start'] == DROP]
require(prior['target_sha256'] == SHA and sha(raw) == record['source_body_sha256']
        and len(other) == 68 and len(raw) == 103, 'probe comparison')
print('prior pre-link identical', sha(raw))
windows = json.loads(Path('research/catalogue/byte-coverage.json').read_bytes())['windows']
rows = {r['start']: r for r in windows}
del windows
text = elf.get_section_by_name('.text')
eh = elf.get_section_by_name('.eh_frame')
got = elf.get_section_by_name('.got')


def get(sec, va, n):
    offset = va - sec['sh_addr']
    require(0 <= offset <= sec.data_size - n, sec.name)
    pos = sec['sh_offset'] + offset
    return data[pos:pos+n]


def frame(at, va):
    header = get(eh, at, 17)
    cie = at + 4 - i32(header, 4)
    require(at + 8 + i32(header, 8) == va, 'FDE PC')
    size = i32(header, 12)
    body = get(text, va, size)
    fde = get(eh, at, i32(header, 0) + 4)
    print('FDE', hex(at), hex(va), size, sha(body))
    return body, fde, cie


def decode(body, va):
    ins = {i.address: i for i in md.disasm(body, va)}
    require(sum(i.size for i in ins.values()) == len(body), 'decode')
    for i in ins.values():
        if i.group(cs.CS_GRP_JUMP) and i.operands[0].type == cs.CS_OP_IMM:
            dest = i.operands[0].imm
            if va <= dest < va + len(body):
                require(dest in ins, 'branch boundary')
    return ins


target, fde, cie = frame(0xd40f4c, DROP)
require(get(eh, cie+8, 4) == b'\x01zR\0' and get(eh, cie+16, 1) == b'\x1b', 'drop CIE')
rel = obj.get_section_by_name('.rela.eh_frame')
sym = obj.get_section(rel['sh_link'])
r, = [r for r in rel.iter_relocations()
      if sym.get_symbol(r['r_info_sym'])['st_shndx'] == obj.get_section_index('.text.release')]
o = r['r_offset']
source_fde = obj.get_section_by_name('.eh_frame').data()
source_fde = source_fde[o-8:o-4+i32(source_fde, o-8)]
require((r['r_info_type'], r['r_addend']) == (2, 0) and source_fde[12:] == fde[12:] + bytes(4),
        'FDE instructions')
print('object FDE', source_fde.hex(), 'R_X86_64_PC32 +8 .text.release A=0',
      'target', fde.hex(), 'equal suffix', len(fde)-12)
changes = [k for k, (a, b) in enumerate(zip(raw, target)) if a != b]
require(len(raw) == len(target) and sha(target) == rows[DROP]['target_body_sha256']
        and rows[DROP]['id'] == 'node115-sysroot-storage-reads-26ac0f0'
        and rows[DROP]['bytes'] == 103 and rows[DROP]['raw_equal_bytes'] == 87
        and ('raw_difference_offsets' not in rows[DROP]
             or rows[DROP]['raw_difference_offsets'] == changes)
        and changes == [23, 24, 25, 26, 33, 34, 35, 36, 58, 59, 60, 61, 91, 92, 93, 94]
        == [k for off, _ in fields for k in range(off, off+4)], 'raw differences')
print('raw equal', len(raw)-len(changes), 'differences', changes)

# Resolve by named callee and unique dynamic relocation, independent of release text.
slots = {}
for off, info, addend in struct.iter_unpack('<QQq', elf.get_section_by_name('.rela.dyn').data()):
    if info == 8 and got['sh_addr'] <= off < got['sh_addr'] + got.data_size:
        slots[off] = addend
places = {}
for name, addr in HELPERS.items():
    slot, = [s for s, dest in slots.items() if dest == addr]
    places[name] = slot
    row = rows[addr]
    body = get(text, addr, row['bytes'])
    require(row['raw_equal'] and row['label'].endswith(' ' + name)
            and sha(body) == row['target_body_sha256'], 'callee identity')
    print(name, 'RELATIVE', hex(slot), hex(addr), len(body), sha(body))


def check_release(code):
    require(len(code) == len(raw), 'extent')
    start = 0
    ins = decode(code, DROP)
    for off, name in fields:
        require(raw[start:off] == code[start:off], 'fixed bytes')
        require(i32(code, off) == places[name] - 4 - (DROP + off), 'GOT displacement')
        i = ins[DROP + off - 2]
        require(i.mnemonic in ('call', 'jmp') and i.disp_offset == 2
                and i.operands[0].mem.base == cs.x86.X86_REG_RIP, 'transfer')
        start = off + 4
    require(raw[start:] == code[start:], 'fixed bytes')


check_release(target)
print('placed 103/103', [(o, i32(target, o)) for o, _ in fields])
bad = bytearray(target)
bad[fields[0][0]] ^= 1
reject(lambda: check_release(bad), 'GOT displacement')
scan, sf, scie = frame(0x112b9ec, SCAN)
require(get(eh, scie+8, 6) == b'\x01zPLR\0' and get(eh, scie+23, 2) == b'\x1b\x1b'
        and sf[16] == 4, 'scan CIE')
lsda = 0x112b9ec + 17 + i32(sf, 17)
table = get(elf.get_section_by_name('.gcc_except_table'), lsda, 92)
ins = decode(scan, SCAN)


def call(site, dest):
    i = ins[site]
    require(i.mnemonic == 'call' and i.operands[0].type == cs.CS_OP_IMM
            and i.operands[0].imm == dest, 'direct edge')


def via(site, name):
    i = ins[site]
    require(i.mnemonic == 'call' and i.operands[0].mem.base == cs.x86.X86_REG_RIP
            and site + i.size + i.disp == places[name], 'peer GOT')


via(0x2698462, 'rocksdb_iter_destroy')
via(0x269846d, 'rocksdb_readoptions_destroy')
via(0x269851c, '_rjem_sdallocx')
call(0x269852a, DROP)
call(0x26984f8, 0x26b51d0)
print('scan peer GOT calls 0x2698462 0x269846d 0x269851c')
print('LSDA', hex(lsda), table.hex())


def routes(buf):
    require(buf[:5] == bytes.fromhex('ff9b5d0157'), 'LSDA header')
    it = iter(buf[5:])

    def uleb():
        val = 0
        for shift in range(0, 35, 7):
            byte = next(it)
            val |= (byte & 127) << shift
            if byte < 128:
                return val
        raise ValueError('uleb')

    found = {}
    for _ in range(15):
        start, size, pad, action = uleb(), uleb(), uleb(), uleb()
        if not pad or action:
            continue
        pc = SCAN + pad
        require(pc in ins, 'landing boundary')
        # Enumerate ordinary intraprocedural paths, assuming calls return.
        todo, visited = [pc], set()
        while todo:
            a = todo.pop()
            if a in visited or a == SCAN + len(scan):
                continue
            visited.add(a)
            if a == 0x269852a:
                continue
            i = ins[a]
            if i.group(cs.CS_GRP_JUMP):
                todo.append(i.operands[0].imm)
            if i.mnemonic not in ('jmp', 'ret', 'ud2'):
                todo.append(a + i.size)
        if 0x269852a in visited:
            sites = [a for a, i in ins.items() if start <= a-SCAN < start+size and i.mnemonic == 'call']
            require(len(sites) == 1, 'protected call count')
            found[sites[0]] = (pc, 0x26984f8 in visited)
    require(next(it, None) is None, 'table length')
    require(found == {0x2698337: (0x2698505, False), 0x26983c8: (0x26984ed, True),
                      0x2698413: (0x2698505, False)}, 'cleanup routes')
    return found


for site, (pad, pair) in routes(table).items():
    print(hex(site), ins[site].op_str, 'landing', hex(pad), 'pair_drop', pair, '-> 0x269852a')
bad = bytearray(table)
# Redirect the middle site to the other valid landing pad, skipping pair cleanup.
pos = table.index(bytes.fromhex('c3070bed0900')) + 3
bad[pos:pos+2] = bytes.fromhex('850a')
reject(lambda: routes(bad), 'cleanup routes')

# Check the two different C++ wrapper releases, including their common PLT exit.
plt = elf.get_section_by_name('.plt')
jmprel = elf.get_section_by_name('.rela.plt')
dynsym = elf.get_section(jmprel['sh_link'])
for fa, name, size in [(0xfed858, 'rocksdb_iter_destroy', 8),
                       (0x13d7624, 'rocksdb_readoptions_destroy', 208)]:
    va = HELPERS[name]
    code, _, _ = frame(fa, va)
    native = list(decode(code, va).values())
    tail, = [i for i in native if i.mnemonic == 'jmp']
    arg = native[native.index(tail)-2]
    require(arg.mnemonic == 'mov' and arg.reg_name(arg.operands[0].reg) == 'esi'
            and arg.operands[1].imm == size, 'size argument')
    entry = tail.operands[0].imm
    stub = next(md.disasm(get(plt, entry, 16), entry))
    require(stub.mnemonic == 'jmp' and stub.operands[0].mem.base == cs.x86.X86_REG_RIP, 'PLT')
    slot = entry + stub.size + stub.disp
    jump, = [r for r in jmprel.iter_relocations() if r['r_offset'] == slot]
    require(jump['r_info_type'] == 7 and dynsym.get_symbol(jump['r_info_sym']).name == '_ZdlPvm',
            'sized delete')
    indirect, = [i for i in native if i.mnemonic == 'call']
    print(name, 'indirect', hex(indirect.address), indirect.op_str,
          'size', size, '_ZdlPvm', hex(entry), 'JUMP_SLOT', hex(slot))
