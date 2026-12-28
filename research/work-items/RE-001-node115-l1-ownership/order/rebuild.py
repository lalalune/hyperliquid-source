"""Check action tags 61, 200 and 392 through the order error switch."""
from io import BytesIO
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent/'arguments'))
from verify import (ELFFile, check, own, sha, display, section, symbols,
                    name, data, refs, dest, compare, record, u32)

REF, SLOT, FN, TABLE = 0x41c6920, 0x64e80f0, 0x41c9b70, 0x7c63cc
PRICE, UNIT = 0x44dbe80, 0x44dbf70
GOT = {'order': (SLOT, FN), '4core3fmt5write': (0x64df6f0, 0x1680500),
       '5floatdNt': (0x64e0a78, 0x1688740), '9Formatter3pad': (0x64df720, 0x167fa70)}


def build(folder, direct):
    flags = ['rustc', '+1.95.0', '--edition=2021', '-O', '-C', 'overflow-checks=yes']
    lib, archive = folder/'liborder.rlib', folder/'oref.a'
    variant = ['--cfg', 'direct'] if direct else []
    subprocess.run(flags + variant + ['-C', 'embed-bitcode=yes', '--crate-type=rlib',
                                     HERE/'order.rs', '-o', lib], check=True)
    subprocess.run(flags + ['-C', 'codegen-units=1', '--extern', f'order={lib}',
                            '--crate-type=staticlib', '-C', 'lto=thin', HERE/'oref.rs',
                            '-o', archive], check=True)
    objs = subprocess.check_output(['ar', 't', archive], text=True).splitlines()
    for prefix in ('oref.oref.', 'oref.liborder.'):
        member, = [m for m in objs if m.startswith(prefix)]
        yield ELFFile(BytesIO(subprocess.check_output(['ar', 'p', archive, member])))


def frame(obj, code, im, fde):
    eh = obj.get_section_by_name('.eh_frame')
    rel, = [r for r, s in refs(obj, eh) if section(obj, s).name == code.name]
    check(rel['r_info_type'] == 2 and rel['r_addend'] == 0, 'frame reference')
    start = rel['r_offset'] - 8
    src = record(eh.data(), start)
    cie = record(eh.data(), start+4-u32(src, 4))
    tgt = record(im.data, im.offset(fde['fde']))
    check(cie == record(im.data, im.offset(fde['cie'])) and
          src[12:].rstrip(b'\0') == tgt[12:].rstrip(b'\0') and
          u32(src, 12) == u32(tgt, 12) == code.data_size, ('CFI', hex(fde['start']), src.hex(), tgt.hex()))
    return dict(cie_va=hex(fde['cie']), fde_va=hex(fde['fde']), cie=cie.hex(),
                source=src.hex(), target=tgt.hex(), extra_source_padding=len(src)-len(tgt))


def measure(im, fdes, folder, direct=False):
    def read(a, n):
        off = im.offset(a)
        return im.data[off:off+n]

    thunk, lib = build(folder, direct)
    functions = {}
    for obj in (thunk, lib):
        for sym in symbols(obj).iter_symbols():
            if sym['st_info']['type'] == 'STT_FUNC' and sym['st_size']:
                a = {'oref': REF, 'order': FN}.get(sym.name)
                if a is None:
                    check('Display' in sym.name, sym.name)
                    a = {54: PRICE, 23: UNIT}[sym['st_size']]
                code = section(obj, sym)
                check(a not in functions and not sym['st_value'] and
                      code.data_size == sym['st_size'] == fdes[a]['end']-a, sym.name)
                functions[a] = (obj, code, sym.name)
    check(set(functions) == {REF, FN, PRICE, UNIT}, 'four complete functions')
    records = []
    for a in (FN, REF, PRICE, UNIT):
        obj, code, label = functions[a]
        raw = code.data()
        body = read(a, len(raw))
        reloc, bindings = [], {}
        for r, s in refs(obj, code):
            i, kind = r['r_offset'], r['r_info_type']
            va = dest(body, a, i)
            sym = name(obj, s)
            check(kind in (2, 9) and r['r_addend'] == -4 and not u32(raw, i), sym)
            reloc.append(dict(offset=i, width=4, type=kind, addend=-4, symbol=sym))
            row = dict(destination=hex(va))
            if kind == 9:
                (slot, target), = [value for pattern, value in GOT.items() if pattern in sym]
                check(va == slot and im.relative[slot] == target and target in fdes, sym)
                row.update(callee=hex(target), end=hex(fdes[target]['end']))
            elif a == FN and i == 35:
                table = section(obj, s)
                check(va == TABLE and table.data() == bytes(27*4), 'table')
            elif section(obj, s).name.startswith('.text'):
                expected = {0x150: PRICE, 0x166: UNIT, 0x1fa: PRICE, 0x2ea: PRICE}[i]
                check(a == FN and va == expected and not s['st_value'] and
                      section(obj, s).name == functions[va][1].name, sym)
                row.update(callee=hex(va))
            else:
                literal = data(obj, s)
                check(literal and literal == read(va, len(literal)), (sym, hex(va)))
                row.update(literal_hex=literal.hex())
            bindings[i] = row
        result = compare(raw, body, reloc)
        mask = {i+j for i in bindings for j in range(4)}
        differences = sorted(set(result['raw_difference_offsets'])-mask)
        residual = list(range(0x2d0, 0x2d7)) if direct and a == FN else []
        check(differences == residual and result['relocation_qualified'] == (not residual), differences)
        if not direct:
            check(not compare(raw, body, reloc[1:])['relocation_qualified'], 'removed relocation')
            for i in range(len(raw)):
                bad = bytearray(body)
                bad[i] ^= 1
                check(compare(raw, bad, reloc)['relocation_qualified'] == (i in mask), i)
                if i in mask:
                    check(any(dest(bad, a, j) != int(b['destination'], 16)
                              for j, b in bindings.items()), 'accepted mutation')
        records.append(dict(symbol=label, start=a, end=fdes[a]['end'], source_hex=raw.hex(),
                            target_hex=body.hex(), relocations=reloc, bindings=bindings,
                            unwind=frame(obj, code, im, fdes[a]), residual=differences, **result))
    arms = []
    entries = read(TABLE, table.data_size)
    for r, s in refs(lib, table):
        i = 4*len(arms)
        off = r['r_addend']-i
        check(r['r_info_type'] == 2 and r['r_offset'] == i and not s['st_value']
              and section(lib, s).name == functions[FN][1].name, 'table relocation')
        check(TABLE+struct.unpack_from('<i', entries, i)[0] == FN+off, 'arm')
        arms.append(dict(selector=i//4, addend=r['r_addend'], offset=off, arm=hex(FN+off)))
    ordered = sorted(arms, key=lambda r: r['offset'])
    check(len(arms) == 27 and ordered[0]['offset'] == 48, 'arm starts')
    for arm, end in zip(ordered, [r['offset'] for r in ordered[1:]]+[fdes[FN]['end']-FN]):
        pos = arm['offset']
        arm['fields'] = [i for i in records[0]['bindings'] if pos <= i < end]
        check(arm['fields'] and end-pos == {1: 61, 2: 88, 6: 85, 13: 54}.get(arm['selector'], 29),
              (arm, end-pos))
        if end-pos == 29:
            field, = arm['fields']
            size = u32(bytes.fromhex(records[0]['source_hex']), pos+19)
            check(field == pos+14 and
                  size == len(bytes.fromhex(records[0]['bindings'][field]['literal_hex'])), 'slice length')
    check(bytes.fromhex(records[0]['bindings'][0x298]['literal_hex']) ==
          struct.pack('<d', 0.01), 'price bound')
    check(len({r['arm'] for r in arms}) == 27 and
          all(TABLE+struct.unpack_from('<i', entries, 4*((i+1)%27))[0] != int(r['arm'], 16)
              for i, r in enumerate(arms)), 'shifted table')
    return dict(records=records, table=hex(TABLE), table_hex=entries.hex(), arms=arms)


def main():
    im = own.Image(own.TARGET.read_bytes())
    fdes = {r['start']: r for r in own.fde_extents(im.data)[1] if r['section'] == '.text'}
    uses = [[tag, hex(pc), hex(text), i] for tag, pc, k, text, args in display.build_model(display.Image(im.data))
            if k == 'T' for i, (a, arg) in enumerate(args) if a == REF and arg == ('sp', 8)]
    check([r[0] for r in uses] == [61, 200, 392] and im.relative[0x64ea678] != FN, 'callers')
    with tempfile.TemporaryDirectory(dir='work') as a, tempfile.TemporaryDirectory(dir='work') as b:
        doc = measure(im, fdes, Path(a))
        check(doc == measure(im, fdes, Path(b)), 'repeat')
        control = measure(im, fdes, Path(a), direct=True)
    doc.update(sha256=own.SHA, uses=uses, direct=control['records'][0])
    path = HERE/'comparison.json'
    raw = json.dumps(doc, indent=2)+'\n'
    excerpt = HERE/'wrapper.bin'
    body = bytes.fromhex(doc['records'][0]['source_hex'])
    if '--write' in sys.argv:
        path.write_text(raw, encoding="utf-8")
        excerpt.write_bytes(body)
    check(path.read_text(encoding="utf-8") == raw and excerpt.read_bytes() == body, 'snapshot')
    outcome = json.loads((HERE.parent/'arguments/outcome.json').read_bytes())
    check(outcome['sha256'] == own.SHA, 'outcome')
    rows = []
    for r, file in [(doc['records'][0], excerpt), (outcome['records'][1], HERE/'outcome.bin')]:
        candidate = file.read_bytes()
        check(candidate.hex() == r['source_hex'] and r['relocation_qualified'], r['symbol'])
        rows.append(dict(start=r['start'], end=r['end'], source_offset=0,
                         source_body_sha256=sha(candidate), relocations=r['relocations']))
    index = HERE/'registry.json'
    summary = json.dumps(dict(sha256=own.SHA, records=rows), indent=2)+'\n'
    if '--write' in sys.argv:
        index.write_text(summary, encoding="utf-8")
    check(index.read_text(encoding="utf-8") == summary, 'registration references')
    print(own.SHA, sha(raw.encode()), uses)
    for row in doc['records']+[doc['direct']]:
        print(hex(row['start']), row['bytes'], 'raw', row['raw_equal_bytes'],
              'unmasked', row['equal_non_relocation_bytes'], 'of', row['non_relocation_bytes'],
              'relocs', len(row['relocations']), 'CFI padding delta', row['unwind']['extra_source_padding'],
              'residual', row['residual'])
    print('table', hex(TABLE), len(doc['arms']), 'arms')


if __name__ == '__main__':
    main()
