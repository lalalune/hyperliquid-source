"""RE-007 #3916. Account fill writer and position value update on Linux node #115."""
import io
import json
import os
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

import capstone
import elftools
from elftools.elf.elffile import ELFFile

from build import (WRITER, UPDATE, RUSTC, FLAGS, HERE, assemble, build, deps, function,
                   need, elf, frame, uw, instructions, location, normalized, read_data)
import vectors

# Offset of the displacement in each STT_FUNC, target operand, expected source role.
SITES = {
    WRITER: [
        (0x93, 0x4717440, '4hash'), (0xc7, 0x3ee6740, '4find'),
        (0x10b, 0x4717ed0, '10or_default'), (0x1cd, 0x64dfb50, 'memcmp'),
        (0x2d2, 0x3708fc0, '12insert_entry'), (0x30f, UPDATE, '11fill_update'),
        (0x33e, 0x3903190, '6remove'), (0x38b, 0x64dfb50, 'memcmp'),
        (0x47b, 0x3708fc0, '12insert_entry'),
    ],
    UPDATE: [
        (0x2f, 0x3cd25c0, '5entry'), (0x79, 0x420adb0, 'perp_default_leverage'),
        (0x134, 0x3708e80, '12insert_entry'), (0x231, 0x4546900, '10insert_mut'),
        (0x330, 0x7c624d, 'message'), (0x337, 0x647dc88, 'location'),
        (0x342, 0x64df770, 'expect_failed'), (0x3af, 0x459808, 'double'),
        (0x3bd, 0x459360, 'double'), (0x3d1, 0x459360, 'double'),
        (0x3e2, 0x458e50, 'double'), (0x411, 0x64768a8, 'location'),
        (0x417, 0x64df830, 'unwrap_failed'), (0x432, 0x6482770, 'location'),
        (0x446, 0x64e4ea8, 'overflow_event'), (0x4b5, 0x6483ec8, 'location'),
        (0x4bb, 0x64df830, 'unwrap_failed'), (0x4e7, 0x4206f70, '6resize'),
        (0x528, 0x44831a0, '15update_leverage'), (0x541, 0x6483ee0, 'location'),
        (0x54f, 0x64e4ea8, 'overflow_event'), (0x56c, 0x7c95fa, 'message'),
        (0x573, 0x6484120, 'vtable'), (0x57a, 0x6482758, 'location'),
        (0x58a, 0x64df6a0, 'unwrap_failed'), (0x591, 0x7db94c, 'message'),
        (0x598, 0x6493768, 'vtable'), (0x59f, 0x6493638, 'location'),
        (0x5af, 0x64df6a0, 'unwrap_failed'),
    ]
}
SLOTS = {0x64df770: 0x1680bd0, 0x64df830: 0x1680c10, 0x64e4ea8: 0x4524e40,
         0x64df6a0: 0x1680c30, 0x64e5b50: WRITER, 0x64df480: 0x6355830, 0x64df490: 0x141e251}
LOC = {
    0x647dc88: ('base/src/l1_map/entry.rs', 64, 17, 'expect'),
    0x64768a8: ('l1/src/perp_meta.rs', 163, 38, 'unwrap'),
    0x6482770: ('l1/src/qtys/impl_sz.rs', 39, 1, 'overflow_event'),
    0x6483ec8: ('l1/src/clearinghouse/clearinghouse.rs', 2383, 82, 'unwrap'),
    0x6483ee0: ('l1/src/qtys/mod.rs', 833, 1, 'overflow_event'),
    0x6482758: ('l1/src/qtys/mod.rs', 848, 1, 'unwrap'),
    0x6493638: ('l1/src/qtys/mod.rs', 847, 1, 'unwrap'),
}
PROFILES = {WRITER: (1, 1176, 239, 1142, 0xebcd44), UPDATE: (16, 1459, 323, 1349, 0xe88f64)}


def target(t, image):
    rel = image.relative()
    for slot, dest in SLOTS.items():
        need(rel[slot] == dest and t.fde_extent(dest) > 0, "dynamic target")
        print("RELATIVE", hex(slot), hex(dest))
    sym, = [i for a, k, x, i in image.relocations() if (a, k, x) == (0x64dfb50, 6, 0)]
    name = ELFFile(io.BytesIO(t.blob)).get_section_by_name('.dynsym').get_symbol(sym).name
    need(name == 'memcmp', "imported comparison")
    print('GLOB_DAT 0x64dfb50', name)
    start, end = image.exact_fde(0x2419810)
    need(end == 0x241a3c0, 'outer FDE')
    edge, = [i for i in instructions(t.read(start, end-start), start) if i.address == 0x2419fde]
    need(edge.mnemonic == 'call' and edge.bytes[:2] == b'\xff\x15'
         and edge.address + edge.size + edge.disp == 0x64e5b50, 'outer call')
    print('caller', hex(start), hex(end), hex(edge.address), edge.bytes.hex(), '-> 0x64e5b50')
    for addr, (path, line, col, _) in LOC.items():
        need(image.location(addr, rel) == (path, line, col), 'target Location')
        print('Location', hex(addr), path, line, col)
    for addr, method in [(0x6484120, 0x41d5100), (0x6493768, 0x4592980)]:
        need(rel[addr+24] == method and t.fde_extent(method) > 0, 'Debug method')
        print('vtable', hex(addr), hex(method), t.fde_extent(method))
    return rel


def data_operand(obj, field, role, dst, t, src):
    symbol = field['symbol']
    if role == 'double':
        with obj.open('rb') as f:
            e = ELFFile(f)
            sym, = e.get_section_by_name('.symtab').get_symbol_by_name(symbol)
            pos = sym['st_value']
            data = e.get_section(sym['st_shndx']).data()[pos:pos+8]
        need(symbol.startswith('.LCPI') and len(data) == 8 and elf.rodata(t, dst, 8) == data, 'literal')
        return data.hex()
    path, section = read_data(obj, symbol)
    if role == 'location':
        file, line, col = location(path, section)
        name = 'map.rs' if dst == 0x647dc88 else 'store.rs'
        need(file.decode() == 'entry/' + name, 'source Location file')
        row = (src.parent / name).read_text().splitlines()[line-1]
        need(row[col-1:].startswith(LOC[dst][3]), 'source Location token')
        if dst in (0x6482758, 0x6493638, 0x6483ec8, 0x64768a8):
            need({0x6482758: 'fill.qty', 0x6493638: 'row.extra', 0x6483ec8: 'value.unwrap',
                  0x64768a8: 'info.unwrap'}[dst] in row, 'unwrap role')
        return [file.decode(), line, col]
    with path.open('rb') as f:
        e = ELFFile(f)
        data = e.get_section_by_name(section).data()
        if role == 'message':
            expected = b'Out of bounds access' if dst == 0x7c624d else b'called `Result::unwrap()` on an `Err` value'
            need(data == expected == elf.rodata(t, dst, len(data)), 'panic message')
            return data.decode()
        need(role == 'vtable' and data == struct.pack('<QQQQ', 0, 0, 1, 0)
             and elf.rodata(t, dst, 24) == data[:24], 'Debug vtable layout')
        rows = e.get_section_by_name('.rela' + section)
        r, = rows.iter_relocations()
        need((r['r_offset'], r['r_info_type'], r['r_addend']) == (24, 1, 0), 'vtable method')
        sym = e.get_section(rows['sh_link']).get_symbol(r['r_info_sym'])
        method = sym.name or e.get_section(sym['st_shndx']).name
        need('fmt' in method and 'TryFromIntError' in method, 'source method ' + method)
        return normalized(method)


def bindings(t, va, obj, fields, ins, src):
    references = [i for i in ins if 'rip' in i.op_str or
                  (i.mnemonic == 'call' and i.imm_size == 4)]
    seen, result = {}, []
    for (off, dest, role), r, op in zip(SITES[va], fields, references, strict=True):
        sym = r['symbol']
        need((r['offset'], r['width'], r['addend']) == (off, 4, -4), 'ELF field')
        need(op.address + op.size == va + off + 4
             and dest == va + off + 4 + struct.unpack('<i', op.bytes[-4:])[0], 'field destination')
        details = None
        if role in ('vtable', 'location', 'message', 'double'):
            # Capstone 5 reports a two-byte displacement on 66 0f 2e.
            # Require the RIP operand, index, actual four bytes and full value.
            need(r['kind'] == 2 and 'rip' in op.op_str and op.disp_offset == op.size - 4
                 and op.disp == struct.unpack('<i', op.bytes[-4:])[0], 'PC32')
            details = data_operand(obj, r, role, dest, t, src)
        else:
            need(role in sym, 'source symbol for ' + role)
            need(seen.setdefault(sym, dest) == dest, 'inconsistent code edge')
            if dest in SLOTS or role == 'memcmp':
                need(r['kind'] == 9 and op.disp_size == 4, 'GOTPCREL')
                if role == 'unwrap_failed':
                    need(('6option' if dest == 0x64df830 else '6result') in sym, 'panic role')
            else:
                need(r['kind'] == 4 and op.mnemonic == 'call' and op.imm_size == 4
                     and t.fde_extent(dest) > 0, 'PLT32')
        result.append(dict(pc=op.address, instruction=op.bytes.hex(), destination=dest, role=role,
                           source=normalized(sym), detail=details))
    return result


def frame_bytes(node, va, path, sym, addr):
    obj = uw.Object(path.read_bytes())
    (_, sec, off, length), = [f for f in obj.functions() if sym in f[0]]
    need(length == PROFILES[va][1] and off == 0, 'STT_FUNC extent')
    need(not uw.differences(obj.frame(sec, off), node.frame(va)), 'CFA or CIE')
    idx, lo, hi, (cie, info), back = obj._sites[sec, off]
    target_cie = 0xca6ed8
    need(node.fdes[va] == dict(fde=addr, cie=target_cie, start=va, end=va+length, lsda=None)
         and cie == node._record_bytes(target_cie) and info['augmentation'] == 'zR', 'CIE binding')
    raw = obj.section(idx)[lo:hi]
    need(len(raw) == 80 and struct.unpack_from('<IIII', raw) == (76, lo+4-back, 0, length),
         'object FDE header ' + str(len(raw)))
    rel = obj.relocations(idx)
    need([p-lo for p in rel if lo <= p < hi] == [8] and obj.place(rel[lo+8]) == (sec, off),
         'FDE code edge')
    data = bytearray(raw)
    struct.pack_into('<Ii', data, 4, addr+4-target_cie, va-addr-8)
    target = node._record_bytes(addr)
    need(data == target, 'placed FDE')
    for j in (0, 4, 8, 12, 16, 79):
        bad = data.copy()
        bad[j] ^= 1
        need(not elf.bp.compare_data(bytes(bad), target, [], {}, addr)['raw_equal'], 'frame control')
    return raw, bytes(data)


def resolve(code, fields, va, schedule):
    """Per-use comparison only. A source constant may have two target addresses."""
    data = bytearray(code)
    for r, (off, dst, _) in zip(fields, schedule, strict=True):
        need(r['offset'] == off and r['addend'] == -4 and r['width'] == 4
             and data[off:off+4] == bytes(4), 'unplaced RELA')
        struct.pack_into('<i', data, off, dst-va-off-4)
    return bytes(data)


def controls(va, code, raw, fields):
    shape = elf.strip(fields)
    mask = {r['offset'] + k for r in fields for k in range(4)}
    need(len(mask) == 4*len(fields), 'overlapping fields')
    full = resolve(code, fields, va, SITES[va])
    need(full == raw, 'use-site displacements')
    for j in range(len(raw)):
        bad = bytearray(raw)
        bad[j] ^= 1
        got = elf.bp.compare(code, bytes(bad), shape)
        need(got['relocation_qualified'] == (j in mask) and bad != full, 'byte mutation')
    for j, (off, dest, role) in enumerate(SITES[va]):
        corrupt = list(SITES[va])
        corrupt[j] = (off, dest+1, role)
        need(resolve(code, fields, va, corrupt) != raw, 'address mutation')
        bad = [dict(f) for f in fields]
        bad[j]['addend'] = -3
        try:
            resolve(code, bad, va, SITES[va])
        except ValueError as error:
            need(str(error) == 'unplaced RELA', 'wrong error')
        else:
            raise ValueError('accepted wrong addend')
    print('rejected', len(raw), 'target edits,', len(fields), 'destination shifts,',
          len(fields), 'bad addends and 6 FDE edits')


def check(t, node, va, src, a, b, offset, data_offset):
    units, length, nins, equal, fde = PROFILES[va]
    sym, body, fields, path = function(a, va)
    other, copy, refs, second = function(b, va)
    need((sym, body, fields) == (other, copy, refs), 'repeated compilation')
    need(t.fde_extent(va) == len(body) == length, 'FDE / compiler extent')
    raw = t.read(va, length)
    ins = instructions(raw, va)
    need(len(ins) == nins, 'instruction count')
    roles = bindings(t, va, path, fields, ins, src)
    need(roles == bindings(t, va, second, refs, ins, src), 'repeated binding')
    original, placed = frame_bytes(node, va, path, sym, fde)
    need((original, placed) == frame_bytes(node, va, second, sym, fde), 'repeated unwind')
    metrics = elf.bp.compare(body, raw, elf.strip(fields))
    need(metrics['relocation_qualified'] and metrics['raw_equal_bytes'] == equal, 'body')
    print(hex(va), normalized(sym), len(body), 'bytes', nins, 'instructions', units, 'CGUs')
    print('target', raw.hex())
    print('object', body.hex())
    print('RELA', len(fields), 'raw', equal, 'outside fields', metrics['non_relocation_bytes'])
    print('FDE', hex(fde), 'object', original.hex(), 'placed', placed.hex())
    report = []
    for r, arm in zip(fields, roles, strict=True):
        print(hex(arm['pc']), arm['instruction'], hex(arm['destination']), arm['role'], arm['detail'])
        if r['kind'] != 4:
            continue
        name = r['symbol'].removeprefix('.text.')
        dest = arm['destination']
        if any(i['start'] == dest for i in report):
            continue
        code, relocations, _ = a[name]
        need(b[name][:2] == (code, relocations), 'helper bytes')
        target_len = t.fde_extent(dest)
        target_code = t.read(dest, target_len)
        rec = dict(start=dest, target_length=target_len, source_length=len(code),
                   source_body_sha256=elf.sha(code), target_body_sha256=elf.sha(target_code))
        if target_len == len(code):
            rec.update(elf.bp.compare(code, target_code, elf.strip(relocations)))
            print('helper object', code.hex())
            print('helper target', target_code.hex())
        print('callee', hex(dest), normalized(name), target_len, len(code),
              rec.get('relocation_qualified', 'unequal length'))
        report.append(rec)
    controls(va, body, raw, fields)
    rec = dict(start=va, end=va + length, codegen_units=units, instructions=nins,
               target_body_sha256=elf.sha(raw), source_body_sha256=elf.sha(body),
               source_offset=offset, source_length=length, source_symbol=normalized(sym),
               relocations=elf.resolve([dict(f, symbol=normalized(f['symbol'])) for f in fields], raw, va),
               bindings=roles, helpers=report, fde=dict(address=fde, size=len(placed), cie=0xca6ed8,
               source_offset=data_offset, object_hex=original.hex(), body_sha256=elf.sha(placed)),
               **metrics)
    return rec, body, placed


def fixtures(src, flags, stream):
    driver = src.parent / 'driver.rs'
    driver.write_text(src.read_text() + '\n' + (HERE / 'fixtures.rs').read_text())
    output = src.parent / 'driver'
    print('fixture', *RUSTC, '<driver> <dependencies> --cfg replay -o <exe>')
    subprocess.run(RUSTC + [str(driver), *flags, '--cfg', 'replay', '-o', str(output)], check=True,
                   env=dict(os.environ, WRITER_DRIVER=str(driver)))
    result = subprocess.run([str(output)], input=stream, check=True, capture_output=True)
    print(result.stdout.decode().strip())
    for label, before, after in [('wide selector', 'selector != 0', 'direction != 0'),
                                 ('signed conversion', 'i64::try_from(fill.qty).unwrap()', 'fill.qty as i64'),
                                 ('price boundary', '*v < i64::MAX as u64', '*v <= i64::MAX as u64')]:
        text = src.read_text()
        need(text.count(before) == 1, label)
        driver.write_text(text.replace(before, after) + '\n' + (HERE / 'fixtures.rs').read_text())
        subprocess.run(RUSTC + [str(driver), *flags, '--cfg', 'replay', '-o', str(output)], check=True,
                       env=dict(os.environ, WRITER_DRIVER=str(driver)))
        run = subprocess.run([str(output)], input=stream, capture_output=True)
        need(run.returncode == 1 and b'failed fixture at line ' in run.stderr, 'mutation ' + label)
        print('rejected Rust change', label, run.stderr.decode().strip().split(': ', 1)[-1])


def main():
    need(sys.argv[1:] in ([], ['--write']), 'usage: prove.py [--write]')
    print('RE-007 #3916 Linux x86-64 node #115', elf.TARGET_SHA256)
    print('Python', sys.version.split()[0], 'pyelftools', elftools.__version__, 'capstone', capstone.__version__)
    version = subprocess.check_output(['rustc', '+1.95.0', '-vV'], text=True)
    need('host: x86_64-unknown-linux-gnu' in version and 'release: 1.95.0' in version, 'toolchain')
    print(version.strip())
    t = elf.Target()
    image, node = vectors.x.Image(t.blob), uw.Image(t.blob)
    target(t, image)
    records, negative = [], []
    bodies, frames = bytearray(), bytearray()
    Path('work').mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir='work') as temp:
        root = Path(temp).resolve()
        flags = deps(Path(os.environ.get('ENTRY_CACHE', temp)).resolve())
        src = assemble(root / 'model')
        for va, (units, *_) in PROFILES.items():
            print('twice', *RUSTC, '<store.rs> <dependencies>', *FLAGS, '-Ccodegen-units=' + str(units),
                  '--remap-path-prefix <model>=entry --out-dir <out>')
            a, b = [build(src, flags, root / (str(units) + run), units) for run in ('one', 'two')]
            rec, code, fde = check(t, node, va, src, a, b, len(bodies), len(frames))
            records.append(rec)
            bodies += code
            frames += fde
            other, count = (UPDATE, 1250) if va == WRITER else (WRITER, 1253)
            n, unaligned, fields, obj = function(a, other)
            need((n, unaligned, fields) == function(b, other)[:3] and len(unaligned) == count
                 and count != t.fde_extent(other), 'cross-profile control')
            print('other profile', hex(other), count, 'bytes', len(fields), 'fields, no mask')
            print('other object', unaligned.hex())
            negative.append(dict(start=other, codegen_units=units, size=count, fields=len(fields),
                                 source_body_sha256=elf.sha(unaligned),
                                 frame_differences=uw.differences(frame(obj, n), node.frame(other))))
        stream = vectors.generate(image)
        vectors.controls(image)
        fixtures(src, flags, stream)
    doc = dict(target_sha256=elf.TARGET_SHA256, records=records, controls=negative,
               fixtures_sha256=elf.sha(stream))
    for name, raw in [('body.bin', bodies), ('frames.bin', frames),
                      ('records.json', (json.dumps(doc, indent=2, sort_keys=True) + '\n').encode())]:
        if '--write' in sys.argv:
            (HERE / name).write_bytes(raw)
        need((HERE / name).read_bytes() == raw, 'drift ' + name)
        print(name, elf.sha(raw))


if __name__ == '__main__':
    main()
