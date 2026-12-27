"""RE-001 #3929. Compare the BookOrder Option<Tif> path including PadAdapter."""
import json
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

from elftools.elf.elffile import ELFFile

ROOT = Path.cwd()
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT/'research/work-items/RE-001-node115-l1-ownership'))
from inventory import own, check, sha
from byte_progress import compare

OPTION, TIF, PAD = 0x23209b0, 0x25eacf0, 0x64078f8
METHODS = (0x1686bd0, 0x1686b70, 0x168aa10)
LITERALS = {35: b'None', 78: b'Some', 125: b'(', 180: b'(\n', 291: b',\n', 314: b')'}


def u32(data, at):
    return struct.unpack_from('<I', data, at)[0]


def record(data, at):
    return data[at:at+4+u32(data, at)]


def dest(body, a, offset):
    return a + offset + 4 + struct.unpack_from('<i', body, offset)[0]


def build(folder, units):
    archive = folder/'optmod.a'
    subprocess.run(['rustc', '+1.95.0', '-O', '-C', 'lto=thin', '-C', f'codegen-units={units}',
                    '-C', 'overflow-checks=yes', '--crate-type=staticlib', HERE/'optmod.rs',
                    '-o', archive], check=True)
    objs = [s for s in subprocess.check_output(['ar', 't', archive], text=True).splitlines()
            if s.startswith(('optmod.optmod.', 'optmod.core-'))]
    subprocess.run(['ar', 'x', archive, *objs], cwd=folder, check=True)
    return [ELFFile.load_from_path(str(folder/o)) for o in objs]


def symbols(elf):
    return elf.get_section_by_name('.symtab')


def function(elf, pattern):
    fn, = [s for s in symbols(elf).iter_symbols() if s['st_info']['type'] == 'STT_FUNC'
           and pattern in s.name and s['st_size']]
    return fn


def section(elf, sym):
    return elf.get_section(sym['st_shndx'])


def name(elf, sym):
    return sym.name or section(elf, sym).name


def refs(elf, sec):
    return [(r, symbols(elf).get_symbol(r['r_info_sym']))
            for r in elf.get_section_by_name('.rela'+sec.name).iter_relocations()]


def data(elf, sym):
    raw = section(elf, sym).data()
    at = sym['st_value']
    return raw[at:at+sym['st_size']] if sym['st_size'] else raw[at:]


def run(folder, im, fdes):
    files = build(folder, 4)
    core, = [e for e in files if any('PadAdapter' in s.name and s['st_size'] for s in symbols(e).iter_symbols())]
    book, = [e for e in files if symbols(e).get_symbol_by_name('as_tif')]
    caller, = [e for e in files if symbols(e).get_symbol_by_name('as_debug')]
    check(book is not caller, 'separate codegen units')

    def read(va, n):
        off = im.offset(va)
        return im.data[off:off+n]

    def frame(elf, code, a):
        frame = elf.get_section_by_name('.eh_frame')
        raw = frame.data()
        r, = [r for r, s in refs(elf, frame) if section(elf, s).name == code.name]
        check(r['r_info_type'] == 2 and not r['r_addend'], 'FDE relocation')
        start = r['r_offset']-8
        local = record(raw, start)
        cie = record(raw, start+4-u32(local, 4))
        row = fdes[a]
        target = record(im.data, im.offset(row['fde']))
        check(cie == record(im.data, im.offset(row['cie'])) and local[:4]+local[12:] ==
              target[:4]+target[12:] and u32(local, 12) == code.data_size, 'CFI '+hex(a))
        return dict(fde_va=hex(row['fde']), cie_va=hex(row['cie']), cie=cie.hex(),
                    source_fde=local.hex(), target_fde=target.hex())

    records = []

    def compare_fn(elf, fn, a):
        code = section(elf, fn)
        raw = code.data()
        check(fn['st_value'] == 0 and fn['st_size'] == len(raw) == fdes[a]['end']-a, fn.name)
        target = read(a, len(raw))
        reloc, by_offset = [], {}
        for r, s in refs(elf, code):
            i = r['r_offset']
            check(r['r_addend'] == -4, 'addend')
            by_offset[i] = s
            reloc.append(dict(offset=i, type=r['r_info_type'], addend=-4, width=4, symbol=name(elf, s)))
        stats = compare(raw, target, reloc)
        check(stats['relocation_qualified'], (hex(a), stats['non_relocation_difference_offsets']))
        mask = {i for r in reloc for i in range(r['offset'], r['offset']+4)}
        for i in range(len(raw)):
            wrong = bytearray(raw)
            wrong[i] ^= 1
            check(compare(wrong, target, reloc)['relocation_qualified'] == (i in mask), i)
        destinations = {i: dest(target, a, i) for i in by_offset}
        records.append(dict(start=a, end=a+len(raw), symbol=fn.name, source_hex=raw.hex(),
                            target_hex=target.hex(), relocations=reloc, source_body_sha256=sha(raw),
                            destinations={i: hex(v) for i, v in destinations.items()},
                            unwind=frame(elf, code, a), **stats))
        return by_offset, destinations

    option = function(caller, 'option..Option')
    tif = function(book, 'RF$T$u20$as$u20$core..fmt..Debug')
    syms, d = compare_fn(caller, option, OPTION)
    check(set(d) == set(LITERALS) | {153, 246, 266}, 'option relocations')
    for i, literal in LITERALS.items():
        s = syms[i]
        if s['st_shndx'] == 'SHN_UNDEF':
            s, = symbols(core).get_symbol_by_name(s.name)
            src = data(core, s)
        else:
            src = data(caller, s)
        check(src[:len(literal)] == literal == read(d[i], len(literal)), i)
    for i in (153, 266):
        check(syms[i].name == tif.name and d[i] == TIF, 'reference Debug')
    check(d[246] == PAD, 'adapter')
    tables, dt = compare_fn(book, tif, TIF)
    check(dt == {12: 0x5f2648, 23: 0x6433d50}, 'table addresses')
    lengths = data(book, tables[12])
    check(lengths == read(dt[12], 40), 'lengths')
    strings = []
    for (r, s), n in zip(refs(book, section(book, tables[23])), struct.unpack('<5Q', lengths), strict=True):
        i = len(strings)*8
        check(r['r_info_type'] == 1 and r['r_offset'] == i and not r['r_addend'], 'pointer')
        text = data(book, s)
        check(len(text) == n and text == read(im.relative[dt[23]+i], n), 'table string')
        strings.append(text.decode())
    check(strings == ['Alo', 'Ioc', 'Gtc', 'FrontendMarket', 'LiquidationMarket'], strings)

    constructor = function(caller, 'as_debug')
    (_, header), = refs(caller, section(caller, constructor))
    (r, method), = refs(caller, section(caller, header))
    check(data(caller, header)[:24] == read(0x642da20, 24) == struct.pack('<3Q', 0, 1, 1)
          and r['r_offset'] == 24 and r['r_info_type'] == 1 and not r['r_addend']
          and section(caller, method).name == section(caller, option).name
          and im.relative[0x642da38] == OPTION, 'Option vtable')

    adapter, = symbols(core).get_symbol_by_name(syms[246].name)
    pad = data(core, adapter)
    check(len(pad) == 48 and pad[:24] == read(PAD, 24), 'adapter header')
    rows = refs(core, section(core, adapter))
    for (r, method), a, kind in zip(rows, METHODS, ('write_str', 'write_char', 'write_fmt'), strict=True):
        offset = 24+8*METHODS.index(a)
        check(r['r_offset'] == offset and r['r_info_type'] == 1 and not r['r_addend'] and
              im.relative[PAD+offset] == a, 'adapter slot')
        fn = function(core, 'PadAdapterNtB7_5Write' + str(len(kind)) + kind if kind != 'write_fmt'
                      else 'PadAdapterNtB6_5Write9write_fmt')
        check(section(core, method).name == section(core, fn).name, 'method')
        s, targets = compare_fn(core, fn, a)
        if kind != 'write_fmt':
            (i, lit), = s.items()
            check(data(core, lit)[:4] == read(targets[i], 4) == b'    ', 'indent')
        else:
            check(s[9].name == adapter.name and s[15].name.endswith('4core3fmt5write')
                  and targets == {9: PAD, 15: 0x64df6f0} and im.relative[targets[15]] == 0x1680500,
                  'fmt::write')
    return dict(sha256=own.SHA, records=records, strings=strings, pad_header=pad[:24].hex(),
                option_slot='0x642da38', pad_methods=list(map(hex, METHODS)))


def controls(doc, im, fdes):
    import capstone
    caller, formatter = doc['records'][:2]
    hits = []
    for a, f in sorted(fdes.items()):
        if f['end']-a != caller['bytes'] or f['section'] != '.text':
            continue
        offset = im.offset(a)
        body = im.data[offset:offset+caller['bytes']]
        if compare(bytes.fromhex(caller['source_hex']), body, caller['relocations'])['relocation_qualified']:
            hits.append([hex(a), hex(dest(body, a, 153)), hex(dest(body, a, 266))])
    check(hits == [['0x23209b0', '0x25eacf0', '0x25eacf0'],
                   ['0x51002f0', '0x51ad190', '0x51ad190']], hits)
    doc['shape_hits'] = hits
    # A rel32 mutation survives masking but fails the call-target check.
    bad = bytearray.fromhex(caller['target_hex'])
    bad[153] ^= 1
    check(compare(bytes.fromhex(caller['source_hex']), bad, caller['relocations'])['relocation_qualified']
          and dest(bad, OPTION, 153) != TIF, 'changed callee')
    check(not compare(bytes.fromhex(formatter['source_hex']), bytes.fromhex(formatter['target_hex']),
                      formatter['relocations'][:1])['relocation_qualified'], 'missing PC32')
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    doc['roots'] = {}
    for a in (0x2329ea0, 0x232a160):
        off = im.offset(a)
        body = im.data[off:off+fdes[a]['end']-a]
        pcs = []
        for va, size, op, operands in md.disasm_lite(body, a):
            m = own.RIP.search(operands)
            if op == 'lea' and m and va+size+int(m[2], 0)*(1 if m[1] == '+' else -1) == 0x642da20:
                pcs.append(hex(va))
        check(pcs, 'missing header LEA')
        doc['roots'][hex(a)] = pcs


EXPECTED_OFFLINE_LOG_EXACT = ['a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301 one CGU 326', '0x23209b0 336 raw 302 unmasked 300 CFI matched', '0x25eacf0 47 raw 40 unmasked 39 CFI matched', '0x1686bd0 630 raw 626 unmasked 626 CFI matched', '0x1686b70 95 raw 91 unmasked 91 CFI matched', '0x168aa10 19 raw 11 unmasked 11 CFI matched']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
        raise AssertionError('offline.log exact mismatch')
    im = own.Image(own.TARGET.read_bytes())
    fdes = {r['start']: r for r in own.fde_extents(im.data)[1]}
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as x, tempfile.TemporaryDirectory(dir=ROOT/'work') as y:
        doc = run(Path(x), im, fdes)
        check(doc == run(Path(y), im, fdes), 'two builds')
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as z:
        one = build(Path(z), 1)
        single, = [e for e in one if symbols(e).get_symbol_by_name('as_debug')]
        size = function(single, 'option..Option')['st_size']
        check(size != 336, 'single-unit control')
        doc['one_cgu_option_bytes'] = size
    controls(doc, im, fdes)
    result = json.dumps(doc, indent=2)+'\n'
    out = HERE/'comparison.json'
    if '--write' in sys.argv:
        out.write_text(result)
    check(out.read_text() == result, 'comparison replay')
    print(own.SHA, 'one CGU', size)
    for r in doc['records']:
        print(hex(r['start']), r['bytes'], 'raw', r['raw_equal_bytes'], 'unmasked',
              r['equal_non_relocation_bytes'], 'CFI matched')


if __name__ == '__main__':
    main()
