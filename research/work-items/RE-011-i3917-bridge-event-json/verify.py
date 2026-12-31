"""RE-011 #3917. Bind the JSON event decoder, both dispatch tables and cleanup."""
import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

import capstone
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from byte_progress import load_registry
from fde_extents import fde_extents

DIGEST = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START, END, TABLE = 0x291f360, 0x291f64d, 0x5fd528
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
NAMES = ['Deposit', 'InvalidatedWithdrawal', 'RequestedWithdrawal', 'FinalizedWithdrawal',
         'FinalizedValidatorSetUpdate', 'RequestedValidatorSetUpdateEvent']
# Object symbol fragment, exact target call destination.
DIRECT = {'10peek_error': 0x1d75420, '17UnitVariantAccess': 0x1e20b30,
          '12variant_seed': 0x1dee070, '12unit_variant': 0x1e3e7c0,
          'E5error': 0x1d77b20, '13drop_in_place': 0x2932240, '_Unwind_Resume': 0x63f0a50}
INDIRECT = {'panic_const_add_overflow': (0x64df520, 0x1681da0),
            'panic_const_sub_overflow': (0x64df848, 0x1681e40),
            'panic_in_cleanup': (0x64df4c0, 0x1680cab)}
LOCATIONS = {'serde_json/src/read.rs': (0x6440bc0, 0x4365e0, 570, 9),
             'serde_json/src/de.rs': (0x6440cb0, 0x443bc0, 1882, 17)}
EDGES = [(0x1ecde20, 0x1ece56f, START), (0x1ecde20, 0x1ece7f2, START),
         (0x1e20b30, 0x1e20bf9, 0x2864e60), (0x1dee070, 0x1dee11f, 0x2864e60)]


def sha(data):
    return hashlib.sha256(data).hexdigest()


def require(ok, why):
    if not ok:
        raise ValueError(why)


def extract(elf, section):
    def relas(s):
        for r in elf.get_section_by_name('.rela' + s.name).iter_relocations():
            sym = elf.get_section_by_name('.symtab').get_symbol(r['r_info_sym'])
            yield r['r_offset'], r['r_info_type'], r['r_addend'], sym

    body, fields = section.data(), []
    table = elf.get_section_by_name('.rodata.' + section.name[6:])
    require(table.data() == bytes(56), 'unlinked dispatch tables')
    arms = []
    for i, kind, add, sym in relas(table):
        require(i == 4*len(arms) and kind == 2 and
                elf.get_section(sym['st_shndx']).name == section.name, 'arm RELA')
        arms.append(START + sym['st_value'] + add - i % 28)
    for i, kind, add, sym in relas(section):
        require(body[i:i+4] == bytes(4), 'nonblank operand')
        symbol = sym.name
        if not symbol:
            symbol = elf.get_section(sym['st_shndx']).name
        if kind == 2:
            data = elf.get_section(sym['st_shndx'])
            require(sym['st_value'] == 0, 'data offset')
            if data.name == table.name:
                require(add in (-4, 24), 'table addend')
                dest = TABLE + add + 4
                name = 'string table' if add == -4 else 'object table'
            else:
                require(data.name.startswith('.data.rel.ro') and data.data_size == 24
                        and data.data()[:8] == bytes(8) and add == -4, 'Location shape')
                (off, k, shift, file_sym), = relas(data)
                require((off, k) == (0, 1), 'file pointer')
                n, line, col = struct.unpack_from('<QII', data.data(), 8)
                j = file_sym['st_value'] + shift
                file = elf.get_section(file_sym['st_shndx'])
                require(file.name.startswith('.rodata'), 'file literal')
                name = file.data()[j:j+n].decode()
                dest, _, l, c = LOCATIONS[name]
                require((line, col) == (l, c), 'object Location mismatch')
        else:
            require(add == -4 and kind in (4, 9), 'call RELA')
            if kind == 9:
                name, = [k for k in INDIRECT if k in symbol]
                dest = INDIRECT[name][0]
            else:
                # The two variant_seed specializations must remain distinct.
                if '17UnitVariantAccess' in symbol:
                    require('12variant_seed' in symbol, 'unit seed')
                    name = '17UnitVariantAccess'
                else:
                    name, = [k for k in DIRECT if k in symbol]
                if name == '12variant_seed':
                    require('13VariantAccess' in symbol, 'object seed')
                if name in ('12variant_seed', '17UnitVariantAccess'):
                    require('9EventType' in symbol and '7StrRead' in symbol, 'wrong visitor')
                if name == '13drop_in_place':
                    require('10serde_json5error5ErrorE' in symbol, 'wrong cleanup')
                dest = DIRECT[name]
        fields.append(dict(offset=i, width=4, type=kind, addend=add,
                           symbol=name, destination=hex(dest)))
    require(len(fields) == 21 and len(arms) == 14, 'RELA count')
    return body, fields, arms


def build():
    vendor = ROOT / 'src/global-constants/vendor/serde_json-1.0.152'
    flags = f'-C symbol-mangling-version=v0 --remap-path-prefix={vendor}=serde_json'
    cmd = ['cargo', '+1.95.0', 'rustc', '--release', '--offline', '--locked',
           '--bin', 'eventbin', '--', '-C', 'save-temps']
    print(' '.join(cmd), flush=True)
    found = []
    with tempfile.TemporaryDirectory(dir=ROOT / 'work') as tmp:
        subprocess.run(cmd, check=True, cwd=HERE, env=dict(os.environ,
                       CARGO_TARGET_DIR=tmp, RUSTFLAGS=flags))
        for obj in Path(tmp).glob('release/deps/eventbin-*.eventbin.*rcgu.o'):
            with obj.open('rb') as stream:
                elf = ELFFile(stream)
                for s in elf.iter_sections():
                    if (s.name.startswith('.text._RINvXNv') and '9EventType' in s.name
                            and '11Deserialize11deserializeQ' in s.name and '7StrRead' in s.name):
                        found.append(extract(elf, s))
    result, = found
    return result


def compare(body, fields, arms, target, tables):
    require(len(body) == len(target) == END-START, 'extent')
    insns = {a: (n, op) for a, n, op, _ in MD.disasm_lite(target, START)}
    require(sum(n for n, _ in insns.values()) == len(body), 'decode')
    mask = set()
    for f in fields:
        i = f['offset']
        size, op = {2: (7, 'lea'), 4: (5, 'call'), 9: (6, 'call')}[f['type']]
        require(insns.get(START+i+4-size) == (size, op), 'operand')
        dest = START+i+4+struct.unpack_from('<i', target, i)[0]
        require(hex(dest) == f['destination'], 'wrong destination ' + hex(START+i))
        mask.update(range(i, i+4))
    require(len(mask) == 84 and all(b == body[i] for i,b in enumerate(target) if i not in mask),
            'ordinary byte or overlapping masks')
    for i, arm in enumerate(arms):
        base = TABLE + (i // 7)*28
        require(arm in insns and arm == base + struct.unpack_from('<i', tables, i*4)[0],
                'arm ' + str(i))


def edge(code, start, site, dest):
    decoded = {a: (size, op, arg) for a,size,op,arg in MD.disasm_lite(code, start)}
    require(decoded.get(site) == (5, 'call', hex(dest)), 'call site ' + hex(site))


def reject(fn, *args):
    try:
        fn(*args)
    except ValueError:
        return 1
    raise RuntimeError('accepted corruption')


def main(write):
    image = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
    require(sha(image) == DIGEST, 'node digest')
    print(HERE.name, DIGEST, flush=True)
    elf = ELFFile(io.BytesIO(image))
    fdes = {r['start']:r['end'] for r in fde_extents(image)[1] if r['section'] == '.text'}
    require(fdes[START] == END, 'FDE')

    def read(section, addr, n):
        s = elf.get_section_by_name(section)
        i = addr - s['sh_addr']
        require(0 <= i <= s.data_size-n, section)
        off = s['sh_offset'] + i
        return image[off:off+n]

    def code(addr):
        return read('.text', addr, fdes[addr]-addr)

    dyn = {r['r_offset']:r['r_addend'] for r in elf.get_section_by_name('.rela.dyn').iter_relocations()
           if r['r_info_type'] == 8 and r['r_info_sym'] == 0}
    for slot, entry in INDIRECT.values():
        read('.got', slot, 8)
        require(dyn[slot] == entry and entry in fdes, 'panic helper')
    plt = DIRECT['_Unwind_Resume']
    stub = read('.plt', plt, 6)
    slot = plt + 6 + struct.unpack_from('<i', stub, 2)[0]
    require(stub[:2] == b'\xff\x25' and slot == 0x64ee178, 'unwind PLT')
    read('.got.plt', slot, 8)
    jump, = [r for r in elf.get_section_by_name('.rela.plt').iter_relocations()
             if r['r_offset'] == slot]
    require(jump['r_info_type'] == 7 and jump['r_addend'] == 0 and
            elf.get_section_by_name('.dynsym').get_symbol(jump['r_info_sym']).name
            == '_Unwind_Resume', 'unwind symbol')
    for name, (addr, ptr, line, col) in LOCATIONS.items():
        n, l, c = struct.unpack('<QII', read('.data.rel.ro', addr+8, 16))
        require(dyn[addr] == ptr and (l,c) == (line,col)
                and read('.rodata', ptr, n).endswith(b'/' + name.encode()), 'Location ' + name)
    visitor = code(0x2864e60)
    require(visitor[0x144:0x150] == b'\x4c\x8d\x05' + struct.pack('<i',0x643e050-0x2864fab)
            + b'\xb9\x06\0\0\0', 'variant list')
    for i, name in enumerate(NAMES):
        a = 0x643e050 + 16*i
        n, = struct.unpack('<Q', read('.data.rel.ro', a+8, 8))
        require(read('.rodata',dyn[a],n) == name.encode(), 'variant ' + name)
    wins = [w for w in load_registry(ROOT)['windows'] if w['target'] == 'node115']
    for addr in [a for a in DIRECT.values() if a != plt] + [e for _,e in INDIRECT.values()]:
        w, = [w for w in wins if w['start'] == addr]
        dep = 'rust-core' if addr in (0x2932240,0x1681da0,0x1681e40,0x1680cab) else 'vendored-crates'
        require(w['end'] == fdes[addr] and w.get('dependency') == dep and
                w['target_body_sha256'] == sha(code(addr)), 'dependency ' + hex(addr))
    controls = 0
    for caller, site, dest in EDGES:
        src = code(caller)
        edge(src, caller, site, dest)
        changed = bytearray(src)
        changed[site-caller+1] ^= 1
        controls += reject(edge, changed, caller, site, dest)
    compiler = subprocess.check_output(['rustc','+1.95.0','-V'],text=True).strip()
    require(compiler.startswith('rustc 1.95.0 '), 'toolchain')
    (ROOT / 'work').mkdir(exist_ok=True)
    body, fields, arms = build()
    require((body, fields, arms) == build(), 'clean rebuild')
    target, tables = code(START), read('.rodata', TABLE, 56)
    compare(body, fields, arms, target, tables)
    controls += reject(compare, bytes([body[0]^1])+body[1:], fields, arms, target, tables)
    for f in fields:
        changed = bytearray(target)
        off = f['offset']
        dest = int(f['destination'],16)
        twin = {0x1e20b30:0x1dee070, TABLE:TABLE+28, TABLE+28:TABLE,
                0x6440bc0:0x6440cb0, 0x6440cb0:0x6440bc0,
                0x64df520:0x64df848, 0x64df848:0x64df520, 0x64df4c0:0x64df520}
        struct.pack_into('<i', changed, off, twin.get(dest,0x1e20b30)-START-off-4)
        controls += reject(compare, body, fields, arms, changed, tables)
    for i in range(14):
        changed = bytearray(tables)
        j = i//7*7 + (i+1)%7
        changed[4*i:4*i+4] = tables[4*j:4*j+4]
        controls += reject(compare, body, fields, arms, target, changed)
    raw = [i for i,b in enumerate(body) if target[i] != b]
    record = dict(sha256=DIGEST, rustc=compiler, start=hex(START), end=hex(END),
                  object_sha256=sha(body), target_sha256=sha(target), raw_differences=raw,
                  non_relocation_differences=0, relocations=fields, rejected=controls,
                  edges=[list(map(hex,e)) for e in EDGES], variants=NAMES,
                  string_arms=list(map(hex,arms[:7])), object_arms=list(map(hex,arms[7:])))
    files = {'event.o.bin':body, 'records.json':(json.dumps(record,indent=2, sort_keys=True)+'\n').encode()}
    overlaps = [w for w in wins if w['start'] < END and START < w['end']]
    path = str(HERE.relative_to(ROOT))
    evidence = path+'/records.json'
    row = dict(id='node115-i3917-bridge-event-json-291f360',
               label='Bridge EventType JSON string and object deserializer (0x291f360)',
               component='bridge', target='node115', start=START, end=END,
               target_body_sha256=sha(target), source=dict(path=path+'/event.o.bin', encoding='binary',
               offset=0, length=len(body), body_sha256=sha(body)),
               source_kind='Independent Rust 1.95.0 Serde derive, unlinked post-ThinLTO object',
               boundary_basis='Complete #115 FDE, two EthEventId callers, both seven-arm tables and 21 RELA bindings',
               evidence=evidence, relocations=dict(path=evidence, pointer=['relocations']))
    require(overlaps == [row] or (write and not overlaps), 'overlap or registry mismatch')
    if write and not overlaps:
        (ROOT / 'work/EventType.row').write_text(json.dumps(row, sort_keys=True))
    for name,data in files.items():
        if write:
            (HERE / name).write_bytes(data)
        else:
            require((HERE / name).read_bytes() == data, name)
    print(compiler, 'two clean builds agree, prior registrations:', len(overlaps))
    print(len(body), 'bytes,', len(raw), 'raw differences, 0 outside RELA, 21 bindings,',
          '14 arms, 4 call sites,', controls, 'controls rejected')


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--write',action='store_true')
    main(parser.parse_args().write)
