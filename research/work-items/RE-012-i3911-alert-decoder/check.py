"""RE-012. Verify the initial IP limiter AlertConfig reader on node #115."""
import argparse
import importlib.util
import json
from pathlib import Path
import struct
import sys

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(HERE.parent/'RE-012-i3911-a-savep'))
from verify_savep import (Driver, SHA256, RESUME, check_edge, compare, displacement,
                          eh_frame_records, image, require, row, sections, sha, stable)

PC = 0x477ad40
END = 0x477bbcb
KEY = b'bucket_limit_mult_threshold'
GOT = {
    0x64e08f8: ('9parse_str', 0x5c56b60),
    0x64e1328: ('10ignore_str', 0x5c56dd0),
    0x64df4a0: ('_rjem_sdallocx', 0x635de30),
    0x64df520: ('panic_const_add_overflow', 0x1681da0),
    0x64df848: ('panic_const_sub_overflow', 0x1681e40),
    0x64df730: ('5panic', 0x1680e60),
    0x64df4c0: ('panic_in_cleanup', 0x1680cab),
}
TEXT = {
    0x451970: KEY[:16], 0x4558d0: KEY[-16:], 0x7e1a0c: KEY,
    0x4325c4: b'\x0fmissing field `\xc0\x01`\0',
    0x43351a: b'\x11duplicate field `\xc0\x01`\0',
    0x7e19e4: b'internal error: entered unreachable code',
    0x7e1a27: b'struct AlertConfig with 1 element', 0x7e1c28: b'struct AlertConfig',
}
DIRECT = {
    0x47799d0: 'peek_error', 0x4779f20: 'ignore_integer', 0x4787e90: 'do_reserve_and_handle',
    0x477abb0: 'DeserializeSeed', 0x477a7e0: 'std..io..error..Error',
    0x477dc80: 'invalid_length', 0x477e6e0: '6custom', 0x477a710: '5error',
    0x477a400: 'peek_invalid_type', 0x477dce0: 'fix_position',
    0x477a760: 'model..AlertConfig', 0x47735c0: 'Display$GT$3fmt',
    0x5c4f180: 'Expected$GT$3fmt', 0x47831a0: 'Expected$GT$3fmt',
}
# Expected ELF VAs in compiler RELA order. These never enter the builds.
DEST = [
    0x47799d0, 0x64e08f8, 0x451970, 0x4558d0, 0x7e1960, 0x64e1328, 0x4779f20,
    0x4787e90, 0x64e1328, 0x47799d0, 0x477abb0, 0x47799d0, 0x477abb0, 0x47799d0,
    0x477a7e0, 0x47799d0, 0x47799d0, 0x64df4a0, 0x6496da0, 0x6496db0, 0x477dc80,
    0x7e1a0c, 0x47735c0, 0x4325c4, 0x477e6e0, 0x477a7e0, 0x64df4a0, 0x477a710,
    0x47799d0, 0x47799d0, 0x47799d0, 0x6496e58, 0x477a400, 0x477dce0, 0x47799d0,
    0x47799d0, 0x47799d0, 0x47799d0, 0x7e1a0c, 0x47735c0, 0x43351a, 0x6496e10,
    0x64df520, 0x7e19e4, 0x6496cf0, 0x64df730, 0x6496e10, 0x64df520, 0x6496e10,
    0x64df520, 0x6496e40, 0x64df848, 0x6496e28, 0x64df848, 0x6496e28, 0x64df520,
    0x6496e40, 0x64df520, 0x7e19e4, 0x6496d08, 0x64df730, 0x64df4a0, 0x63f0a50,
    0x477a760, 0x477a760, 0x477a760, 0x477a760, 0x63f0a50, 0x64df4c0,
]


def literal(im, units, obj, sym, addr, add=0):
    owner, sec, pos = units.data(obj, sym)
    pos += add
    value = TEXT[addr]
    require(owner.data[sec][pos:pos+len(value)] == value == im.read(addr, len(value)), 'literal')
    return value.hex()


def helper(im, units, obj, sym, addr, helpers):
    fn = units.func(obj, sym)
    r = row(im, units, addr, fn, 0)
    require(DIRECT[addr] in fn[1] and r['comparison'] and r['comparison']['relocation_qualified'],
            f'helper {addr:#x}')
    if addr == 0x47831a0:
        (off, kind, add, name), = fn[0].rela(fn[2])
        require((off, kind, add) == (14, 2, -4) and
                displacement(addr, bytes.fromhex(r['target']), off) == 0x7e1c28, 'visitor')
        r['literal'] = literal(im, units, fn[0], name, 0x7e1c28)
    del r['source_offset']
    r['source_hex'] = fn[3].hex()
    require(helpers.setdefault(addr, r) == r, 'helper changed')


def data(im, units, fn, sym, addr, helpers):
    if addr in TEXT:
        return dict(literal=literal(im, units, fn[0], sym, addr))
    obj, sec, pos = units.data(fn[0], sym)
    raw = obj.data[sec]
    require(pos == 0, 'interior data reference')
    refs = list(obj.rela(sec))
    if addr == 0x7e1960:
        require(raw == bytes(132) and len(refs) == 33, 'switch size')
        entries = []
        for i, (off, kind, add, target) in enumerate(refs):
            dest = PC + add - off
            require((off, kind, target[1], target[2]) == (4*i, 2, fn[2], 0) and PC <= dest < END
                    and addr + struct.unpack('<i', im.read(addr+off, 4))[0] == dest, 'switch entry')
            entries.append(dest)
        return dict(switch=entries)
    (off, kind, add, target), = refs
    require(kind == 1, 'absolute relocation')
    linked = im.relative()[addr+off]
    if addr in (0x6496db0, 0x6496e58):
        expect = (16, 8, 0x5c4f180) if addr == 0x6496db0 else (0, 1, 0x47831a0)
        require((off, add, linked) == (24, 0, expect[2]) and
                raw == im.read(addr, 32) == struct.pack('<4Q', 0, *expect[:2], 0), 'Expected table')
        helper(im, units, obj, target, linked, helpers)
        return dict(vtable=raw.hex(), method=linked)
    require(off == 0, 'data pointer')
    if addr == 0x6496da0:
        require(linked == 0x7e1a27 and raw == im.read(addr, 16) == struct.pack('<QQ', 0, 33), 'length')
        return dict(address=linked, literal=literal(im, units, obj, target, linked, add))
    require(addr in (0x6496cf0, 0x6496d08, 0x6496e10, 0x6496e28, 0x6496e40), 'panic site')
    zero, size, line, col = struct.unpack('<QQII', raw)
    source, section, start = units.data(obj, target)
    path = source.data[section][start+add:start+add+size].decode()
    native, ln, column = im.location(addr, im.relative())
    suffix = '/src/read.rs' if addr == 0x6496e10 else '/src/de.rs'
    require(not zero and (line, col) == (ln, column) and path.endswith(suffix)
            and native.endswith('/serde_json'+suffix), 'panic file and coordinates')
    return dict(file=suffix, native_length=len(native), line=line, column=col)


def bindings(im, units, fn, native):
    result, helpers = [], {}
    for (off, kind, add, sym), addr in zip(fn[0].rela(fn[2]), DEST, strict=True):
        name = stable(sym[0])
        r = dict(offset=off, kind=kind, addend=add, symbol=name, destination=addr)
        require(add == -4 and displacement(PC, native, off) == addr, 'operand')
        if addr in GOT:
            token, expected = GOT[addr]
            require(kind == 9 and token in name and im.relative()[addr] == expected, 'GOT')
            r['target'] = expected
        elif addr == RESUME:
            check_edge(im, PC, native, r, addr)
        elif addr in DIRECT:
            require(kind == (2 if addr == 0x47735c0 else 4), 'function reference')
            helper(im, units, fn[0], sym, addr, helpers)
        else:
            require(kind == 2, 'PC32')
            r.update(data(im, units, fn, sym, addr, helpers))
        result.append(r)
    require(set(helpers) == set(DIRECT), 'missing helper')
    return result, list(helpers.values())


def frame(data, pos):
    return data[pos:pos+4+struct.unpack_from('<I', data, pos)[0]]


def unwind(im, out, fn, info):
    hits = []
    for file in out.glob('driver.model.*.o'):
        with file.open('rb') as stream:
            elf = ELFFile(stream)
            for sym in elf.get_section_by_name('.symtab').get_symbol_by_name(fn[1]) or []:
                if not sym['st_size']:
                    continue
                section = elf.get_section(sym['st_shndx'])
                require(sym['st_info']['type'] == 'STT_FUNC' and sym['st_value'] == 0 and
                        sym['st_size'] == section.data_size and section.data() == fn[3], 'function')
                links = elf.get_section_by_name('.rela.eh_frame')
                names = elf.get_section(links['sh_link'])
                field, = (r for r in links.iter_relocations()
                          if names.get_symbol(r['r_info_sym'])['st_shndx'] == sym['st_shndx'])
                require((field['r_info_type'], field['r_addend']) == (2, 0), 'FDE link')
                hits.append(frame(elf.get_section_by_name('.eh_frame').data(), field['r_offset']-8))
    compiled, = hits
    native = frame(im.blob, info['fde'])
    table = fn[0].data.get('.gcc_except_table.' + fn[1], b'')
    require(info['lsda'] and len(table) == 140 and not list(fn[0].rela('.gcc_except_table.' + fn[1])), 'LSDA presence')
    target = im.read(info['lsda'], len(table)) if table else b''
    pos = 21 if table else 17
    require(len(compiled) == len(native) + 4 and native[12:17] == compiled[12:17] and
            native[pos:] + bytes(4) == compiled[pos:] and table == target, 'CFI or LSDA')
    return dict(frame=info, source_fde=compiled.hex(), target_fde=native.hex(),
                source_lsda=table.hex(), target_lsda=target.hex())


def register(report):
    spec = importlib.util.spec_from_file_location(
        'forwarders', HERE.parent/'RE-012-node115-channel-forwarder-workers/rebuild.py')
    reg = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(reg)
    reg.PACKET = reg.LINK.PACKET = HERE
    reg.LINK.REL = HERE.relative_to(ROOT).as_posix()
    reg.LINK.ID = 'transport-alert-decoder'
    reg.LINK.FUNCTIONS = {'decode': (PC, 'IP limiter AlertConfig initial JSON struct decoder')}
    reg.SHARD = ROOT/'research/byte-windows/fp-transport.json'
    pretty = reg.SHARD.read_text(encoding="utf-8").startswith('{\n  "schema_version"')
    reg.register(report)
    if pretty:
        reg.SHARD.write_text(json.dumps(json.loads(reg.SHARD.read_text(encoding="utf-8")), indent=2)+'\n', encoding="utf-8")


def decoder(units):
    name, = (n for n in units.all if n.startswith('_ZN98_') and 'serde_json' in n
             and '18deserialize_struct' in n)
    return units.func(None, (name, '', 0, 0, 2))


def run(im, info, work):
    paths = []
    for site, dest in [(0x47737fe, 0x47798c0), (0x4779905, PC)]:
        ins = im.read(site, 5)
        require(ins[0] == 0xe8 and displacement(site, ins, 1) == dest, 'caller')
        paths.append(dict(site=site, caller=im.fde(site), bytes=ins.hex(), callee=dest))
    units = Driver(work/'decoder')
    fn = decoder(units)
    record = row(im, units, PC, fn, 0)
    native = bytes.fromhex(record['target'])
    require(record['comparison'] and record['comparison']['relocation_qualified'], 'decoder drift')
    edges, helpers = bindings(im, units, fn, native)
    record.update(component='transport', function='decode', bindings=edges,
                  unwind=unwind(im, work/'decoder', fn, info))
    control = Driver(work/'control')
    other = decoder(control)
    mismatch = row(im, control, PC, other, 0)
    require(len(other[3]) == 3645 and mismatch['comparison'] is None, 'drop users control')
    mismatch['source_hex'] = other[3].hex()
    mismatch['calls'] = [stable(s[0]) for o, k, a, s in other[0].rela(other[2]) if k == 4]
    require(sum('ErrorCode' in n for n in mismatch['calls']) == 2, 'error cleanup control')
    return dict(target_sha256=SHA256, records=[record], callers=paths, witnesses=helpers,
                control=mismatch), fn[3]


def controls(im, record, raw):
    def accepts(buf):
        return len(buf) == len(raw) and compare(raw, buf, record['relocations'])['relocation_qualified'] and all(
            displacement(PC, buf, edge['offset']) == edge['destination'] for edge in record['bindings'])
    native = bytes.fromhex(record['target'])
    require(accepts(native) and not accepts(native[:-1]) and not accepts(im.read(PC+1, len(raw))), 'bounds')
    for pos in range(len(raw)):
        bad = bytearray(native)
        bad[pos] ^= 1
        require(not accepts(bad), 'accepted corruption')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('first', type=Path)
    parser.add_argument('second', type=Path)
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--register', action='store_true')
    args = parser.parse_args()
    require(not args.first.samefile(args.second), 'distinct builds required')
    im = image()
    require(sha(im.blob) == SHA256 and im.exact_fde(PC) == (PC, END), 'node #115')
    info, = (r for r in eh_frame_records(im.blob, sections(im.blob))[1] if r['start'] == PC)
    result, raw = run(im, info, args.first)
    require((result, raw) == run(im, info, args.second), 'rebuild drift')
    rec, = result['records']
    controls(im, rec, raw)
    for name, body in [('records.json', (json.dumps(result, sort_keys=True, indent=2)+'\n').encode()),
                       ('rebuilt.bin', raw)]:
        if args.write:
            (HERE/name).write_bytes(body)
        require((HERE/name).read_bytes() == body, name)
    if args.register:
        register(result)
    score = rec['comparison']
    print(HERE.name, SHA256, 'two builds equal')
    print(hex(PC), hex(END), 'raw', score['raw_equal_bytes'], '/', len(raw),
          'outside fields', score['equal_non_relocation_bytes'], '/', score['non_relocation_bytes'])
    print(len(rec['bindings']), 'RELA fields,', len(set(DEST)), 'destinations,',
          len(result['witnesses']), 'uncredited helpers, 33 switch entries, 2 vtables')
    print('CFI instructions and 140 LSDA bytes equal. Without drop users:', result['control']['source_size'])
    print(len(raw), 'single-byte flips, shifted and truncated controls rejected')
