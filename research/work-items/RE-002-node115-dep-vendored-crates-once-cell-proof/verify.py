"""Offline only. Run from the checkout root with the node FDE index available."""
import csv
import hashlib
import io
import json
import os
from pathlib import Path
import struct
import subprocess
import tarfile
import tempfile

import capstone as cs
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
PINS = {
    '1.19.0': '3fdb12b2476b595f9358c5161aa467c2438859caa136dec86c26fdd2efe17b92',
    '1.21.4': '9f7c3e4beb33f85d45ae3e3a1792185706c8e16d043238c593331cc7cd313b50',
}
# initialize, vtable, FnOnce shim, FnMut closure, representative direct caller
CHAINS = [
    (0x172dfc0, 0x640dbb0, 0x1725ff0, 0x172e010, 0x16bffa0),
    (0x176eca0, 0x6410878, 0x176d460, 0x176ecf0, 0x176b890),
    (0x43ccd70, 0x6487df8, 0x4354360, 0x43ccdc0, 0x4305850),
]
WAIT, DROP, HASH = 0x5baafe0, 0x5baaef0, 0x1426dc0
RUST = ['rustc', '+1.95.0', '--edition=2021', '-O']


def digest(data):
    return hashlib.sha256(data).hexdigest()


def one(seq):
    item, = seq
    return item


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


raw = Path('artifacts/node/115/hl-node').read_bytes()
check(digest(raw) == SHA, 'node digest')
print('node115', SHA)
elf = ELFFile(io.BytesIO(raw))
sections = [elf.get_section_by_name(n) for n in ('.text', '.rodata', '.data.rel.ro', '.eh_frame')]


def read(addr, size):
    sec = one(s for s in sections if 0 <= addr-s['sh_addr'] <= s['sh_size']-size)
    off = addr-sec['sh_addr']+sec['sh_offset']
    return raw[off:off+size]


relative = {a: c for a, t, c in struct.iter_unpack('<QQq', elf.get_section_by_name('.rela.dyn').data())
            if t == 8}
with open('work/index/node-115-fde.tsv') as f:
    index = {int(r['start_va'], 16): r for r in csv.DictReader(f, delimiter='\t')}
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def body(addr):
    row = index[addr]
    record = int(row['fde_va'], 16)
    # #115 .eh_frame uses pcrel sdata4 for these initial locations.
    delta, length = struct.unpack('<iI', read(record+8, 8))
    check(record+8+delta == addr and addr+length == int(row['end_va'], 16), 'ELF FDE')
    return read(addr, length)


def decode(addr):
    data = body(addr)
    ins = list(md.disasm(data, addr))
    check(sum(i.size for i in ins) == len(data), 'incomplete decode')
    return ins


def rip(i):
    return i.address + i.size + i.disp


inv = json.loads((HERE.parent/'RE-002-node115-vendor-inventory/inventory.json').read_text())
prov = json.loads((HERE.parent/'RE-002-build-provenance/provenance-115.json').read_text())
vendor = one(r for r in inv['vendored'] if r['directory'] == 'once_cell')
fact = one(r for r in prov['facts'] if r['key'] == 'crate.z_vendor_dir'
           and r['value']['dir'] == 'once_cell')
prefix = b'z_vendor/once_cell/'
check(inv['target']['sha256'] == SHA and vendor['version_in_path'] is None
      and fact['value']['version_in_path'] is None and not raw.count(b'z_forks/once_cell/')
      and raw.count(prefix) == fact['evidence']['occurrences'] == 2
      and raw.index(prefix) == int(fact['evidence']['file_offset'], 16), 'inventory')
locations = {}
for path in vendor['source_files']:
    name = b'/home/ubuntu/hl/code_Mainnet/' + prefix + path.encode()
    ptr = raw.index(name)
    for addr, dest in sorted(relative.items()):
        if dest == ptr:
            size, line, col = struct.unpack('<QII', read(addr+8, 16))
            check(size == len(name) and read(dest, size) == name, 'path slice')
            locations[addr] = (path, line, col)
            print(hex(addr), path, line, col)
check(sorted(locations.values()) == [('src/imp_std.rs', 155, 9), ('src/imp_std.rs', 161, 54)] +
      [('src/lib.rs', 1321, 25)]*3, 'coordinates')
guard = decode(DROP)
check({rip(i) for i in guard if i.mnemonic == 'lea'} & locations.keys()
      == {0x64bcde0, 0x64bcdf8}, 'guard panic sites')
wait = {i.address: i for i in decode(WAIT)}
check(wait[0x5bab069].mnemonic == 'call' and wait[0x5bab069].op_str == 'qword ptr [rax + 0x20]'
      and wait[0x5bab06c].op_str == 'al, al' and wait[0x5bab06e].mnemonic == 'je'
      and wait[0x5bab06e].operands[0].imm == 0x5bab079
      and wait[0x5bab070].operands[1].imm == 2, 'dispatch')
for site in (0x5bab07e, 0x5bab091):
    check(wait[site].mnemonic == 'call' and relative[rip(wait[site])] == DROP, 'guard edge')
check(digest(body(HASH)) == 'c0bcb2b6ef76aa7c1d7185727cee62be96891f16ec885b5a9a53142373c1f3ff',
      'catalogued Header::hash_slow body')
print('wait +0x20 dispatch, success state 2, normal and cleanup guard', hex(DROP))
for init, vt, shim, closure, caller in CHAINS:
    site = one(i.address for i in decode(caller) if i.mnemonic == 'call'
               and i.operands[0].type == cs.CS_OP_IMM and i.operands[0].imm == init)
    check((relative[vt+24], relative[vt+32]) == (shim, closure), 'vtable targets')
    print(f'{caller:#x} call@{site:#x} -> {init:#x} table={vt:#x} +24={shim:#x} +32={closure:#x}')
    for addr in (shim, closure):
        ins = decode(addr)
        check(ins[-1].mnemonic == 'ret' and not any(i.group(cs.CS_GRP_JUMP) for i in ins)
              and relative[rip(one(i for i in ins if i.mnemonic == 'call'))] == HASH, 'callback CFG')
        print(hex(addr), len(body(addr)), digest(body(addr)), '->', hex(HASH))


def build(version, tmp):
    home = Path(os.environ.get('CARGO_HOME', Path.home()/'.cargo'))
    crate = 'once_cell-' + version
    archive = next((home/'registry/cache').glob('*/'+crate+'.crate')).read_bytes()
    check(digest(archive) == PINS[version], 'archive digest')
    print(version, digest(archive))
    with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
        for name in ('lib.rs', 'imp_std.rs', 'race.rs'):
            (tmp/name).write_bytes(tar.extractfile(crate+'/src/'+name).read())
    lines = (tmp/'lib.rs').read_text().splitlines()
    poison = one(n for n, s in enumerate(lines, 1) if n > 1200 and
                 s.startswith('                None => panic!("Lazy instance has previously been poisoned")'))
    check(poison == {"1.19.0": 1311, "1.21.4": 1321}[version] and
          lines[poison-1][24:].startswith("panic!"), "sync poison coordinate")
    std = (tmp/'imp_std.rs').read_text().splitlines()
    check(std[154][8:].startswith('assert_eq!(state, RUNNING)') and
          std[160][53:].startswith('unwrap()'), 'imp_std coordinates')
    print('imp_std both agree, sync poison', poison, 'matches target:', poison == 1321)
    subprocess.run(RUST + ['--crate-type=rlib', '--crate-name', 'once_cell', '--cfg', 'feature="std"',
                           '--cfg', 'feature="alloc"', 'lib.rs', '-o', 'libonce_cell.rlib'], cwd=tmp, check=True)
    subprocess.run(RUST + ['--crate-type=lib', '--emit=obj', '--extern', 'once_cell=libonce_cell.rlib',
                           str(HERE/'probe.rs'), '-o', 'probe.o'], cwd=tmp, check=True)
    return ELFFile(io.BytesIO((tmp/'probe.o').read_bytes()))


def relocations(obj, sec):
    rel = obj.get_section_by_name('.rela'+sec.name)
    syms = obj.get_section(rel['sh_link'])
    for r in rel.iter_relocations():
        sym = syms.get_symbol(r['r_info_sym'])
        name = sym.name or obj.get_section(sym['st_shndx']).name
        yield r['r_offset'], r['r_info_type'], r['r_addend'], name


def compare(obj, start, section, fields, target):
    source = section.data()
    linked = bytearray(source)
    rels = sorted(relocations(obj, section))
    check(len(rels) == len(fields), 'relocation count')
    for (off, kind, add, name), (pos, typ, symbol, binding) in zip(rels, fields):
        check((off, kind, add) == (pos, typ, -4) and symbol in name, 'relocation identity')
        struct.pack_into('<i', linked, off, binding + add - (start + off))
    check(linked == target, 'linked body mismatch')
    diff = [i for i, (x, y) in enumerate(zip(source, target)) if x != y]
    print(f'{start:#x} raw_diff={diff} linked={len(linked)}/{len(target)}')


compiler = subprocess.check_output(['rustc', '+1.95.0', '-vV'], text=True)
check('59807616e1fa2540724bfbac14d7976d7e4a3860' in compiler, 'compiler')
print(compiler.strip())
for version in PINS:
    with tempfile.TemporaryDirectory(dir='work') as directory:
        obj = build(version, Path(directory))
    texts = [s for s in obj.iter_sections() if s.name.startswith('.text.')]
    init_sec = one(s for s in texts if '10initialize17h' in s.name)
    shim_sec = one(s for s in texts if 'vtable.shim' in s.name)
    closure_sec = one(s for s in texts if '10initialize28_' in s.name)
    table = one(s for s in obj.iter_sections() if s.name.startswith('.data.rel.ro.'))
    check(sorted(relocations(obj, table)) == [(24, 1, 0, shim_sec.name), (32, 1, 0, closure_sec.name)],
          'object vtable edges')
    check(relative[0x64e2260] == WAIT and relative[0x64df880] == HASH, 'GOT bindings')
    for init, vt, shim, closure, _ in CHAINS:
        check(len(table.data()) == 40 and read(vt, 24) == table.data()[:24], 'table header')
        compare(obj, init, init_sec, [(51, 2, table.name, vt), (62, 9, 'initialize_or_wait', 0x64e2260)], body(init))
        compare(obj, shim, shim_sec, [(27, 9, 'hash_slow', 0x64df880)], body(shim))
        fields = [(26, 9, 'hash_slow', 0x64df880)]
        compare(obj, closure, closure_sec, fields, body(closure))
    for pos in (26, 36):
        bad = bytearray(body(closure))
        bad[pos] ^= 1
        try:
            compare(obj, closure, closure_sec, fields, bad)
        except ValueError as err:
            if str(err) != 'linked body mismatch':
                raise
            print('rejected flipped byte', hex(closure+pos))
        else:
            raise RuntimeError('corruption accepted')
