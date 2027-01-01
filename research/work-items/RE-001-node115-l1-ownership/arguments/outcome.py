"""Resolve tag 403 beyond a registered nine-byte reference thunk."""
from io import BytesIO
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

from verify import (HERE, ELFFile, check, own, sha, display, section, symbols,
                    name, data, refs, dest, compare, record, u32)

REF, SLOT, FN, TABLE = 0x41c6910, 0x64ea678, 0x41cad80, 0x7c6450


def build(folder):
    flags = ['rustc', '+1.95.0', '--edition=2021', '-O', '-C', 'overflow-checks=yes']
    lib, archive = folder/'liboutcome.rlib', folder/'dispatch.a'
    subprocess.run(flags + ['-C', 'embed-bitcode=yes', '--crate-type=rlib', HERE/'outcome.rs',
                            '-o', lib], check=True)
    subprocess.run(flags + ['-C', 'codegen-units=1', '--extern', f'outcome={lib}',
                            '--crate-type=staticlib', '-C', 'lto=thin', HERE/'dispatch.rs',
                            '-o', archive], check=True)
    objs = subprocess.check_output(['ar', 't', archive], text=True).splitlines()
    for prefix in ('dispatch.dispatch.', 'dispatch.liboutcome.'):
        member, = [m for m in objs if m.startswith(prefix)]
        yield ELFFile(BytesIO(subprocess.check_output(['ar', 'p', archive, member])))


def leaf_unwind(obj, code, im, fde):
    frame = obj.get_section_by_name('.eh_frame')
    (r, symbol), = refs(obj, frame)
    check(section(obj, symbol).name == code.name and r['r_info_type'] == 2
          and not r['r_addend'], 'leaf FDE')
    start = r['r_offset'] - 8
    src = record(frame.data(), start)
    cie = record(frame.data(), start+4-u32(src, 4))
    target = record(im.data, im.offset(fde['fde']))
    # These leaf frames have zero augmentation length and only DW_CFA_nop.
    check(cie == record(im.data, im.offset(fde['cie'])) and
          all(u32(b, 12) == code.data_size and len(b) in (20, 24)
              and not any(b[16:]) for b in (src, target)), 'leaf CFI')
    return dict(cie=cie.hex(), source=src.hex(), target=target.hex(),
                cie_va=hex(fde['cie']), fde_va=hex(fde['fde']),
                extra_source_nops=len(src)-len(target))


def measure(im, fdes, folder):
    def read(a, n):
        off = im.offset(a)
        return im.data[off:off+n]

    records = []
    for obj, symbol, start, size in zip(build(folder), ['dispatch', 'outcome'],
                                         [REF, FN], [9, 269], strict=True):
        fn, = symbols(obj).get_symbol_by_name(symbol)
        code = section(obj, fn)
        raw, body = code.data(), read(start, size)
        check(fn['st_value'] == 0 and fn['st_info']['type'] == 'STT_FUNC' and
              fn['st_size'] == size == len(raw) == fdes[start]['end']-start, symbol)
        relocs, bindings = [], {}
        for r, s in refs(obj, code):
            i = r['r_offset']
            check(r['r_info_type'] == (9 if start == REF else 2) and
                  r['r_addend'] == -4 and not u32(raw, i), symbol)
            relocs.append(dict(offset=i, width=4, type=r['r_info_type'],
                               symbol=name(obj, s), addend=-4))
            bindings[i] = (s, dest(body, start, i))
        result = compare(raw, body, relocs)
        check(result['relocation_qualified'], result)
        mask = {i+j for i in bindings for j in range(4)}
        for i in range(size):
            mutated = bytearray(body)
            mutated[i] ^= 1
            check(compare(raw, mutated, relocs)['relocation_qualified'] == (i in mask), i)
            if i in mask:
                check(any(dest(mutated, start, j) != va for j, (_, va) in bindings.items()), i)
        records.append(dict(symbol=symbol, start=start, end=start+size, source_hex=raw.hex(),
                            target_hex=body.hex(), relocations=relocs, unwind=leaf_unwind(obj, code, im, fdes[start]),
                            destinations={i: hex(v) for i, (_, v) in bindings.items()}, **result))
        if start == REF:
            check(list(bindings) == [5] and bindings[5][0].name == 'outcome' and
                  bindings[5][1] == SLOT and im.relative[SLOT] == FN, 'GOT')
            check(im.relative[0x64e80f0] != FN, 'order error slot')
    table = section(obj, bindings[6][0])
    check(len(bindings) == 11 and bindings[6][1] == TABLE and
          table.data() == bytes(40), 'table')
    entries = read(TABLE, 40)
    arms = []
    for r, s in refs(obj, table):
        i = 4*len(arms)
        off = r['r_addend']-i
        check(r['r_info_type'] == 2 and r['r_offset'] == i and
              section(obj, s).name == code.name and not s['st_value'], 'PC32')
        check(TABLE+struct.unpack_from('<i', entries, i)[0] == FN+off, 'switch destination')
        lit, va = bindings[off+14]
        text = data(obj, lit)
        check(len(text) == u32(raw, off+19) and text == read(va, len(text)), 'text')
        arms.append(dict(selector=i//4, addend=r['r_addend'], arm=hex(FN+off),
                         va=hex(va), literal=text.decode()))
    check(len({r['arm'] for r in arms}) == len(arms) == 10 and
          {int(r['arm'], 16)-FN for r in arms} == set(range(19, 269, 25)), 'arm coverage')
    return dict(sha256=own.SHA, records=records, slot=hex(SLOT), table=hex(TABLE),
                table_hex=entries.hex(), arms=arms)


def main():
    im = own.Image(own.TARGET.read_bytes())
    fdes = {r['start']: r for r in own.fde_extents(im.data)[1] if r['section'] == '.text'}
    tag, arm, kind, template, args = display.build_model(display.Image(im.data))[403]
    check(tag == 403 and kind == 'T' and args == ((REF, ('sp', 2)),), 'caller')
    with tempfile.TemporaryDirectory(dir='work') as first, tempfile.TemporaryDirectory(dir='work') as second:
        result = measure(im, fdes, Path(first))
        check(result == measure(im, fdes, Path(second)), 'rebuild')
    result.update(tag=tag, caller_arm=hex(arm), template=hex(template))
    path = HERE/'outcome.json'
    raw = json.dumps(result, indent=2, sort_keys=True)+'\n'
    if '--write' in sys.argv:
        path.write_text(raw)
    check(path.read_text() == raw, 'replay')
    print(own.SHA, sha(raw.encode()), tag, hex(arm), hex(template))
    for row in result['records']:
        print(hex(row['start']), row['bytes'], 'raw', row['raw_equal_bytes'],
              'unmasked', row['equal_non_relocation_bytes'], 'extra source CFI nops', row['unwind']['extra_source_nops'])
    print('table', hex(TABLE), len(result['arms']), 'distinct arms and strings')


if __name__ == '__main__':
    main()
