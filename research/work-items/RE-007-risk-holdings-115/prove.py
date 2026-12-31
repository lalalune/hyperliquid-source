"""RE-007 #3916. Whole-symbol, unwind and fixture checks of two holdings operations."""
# SPDX-License-Identifier: MIT
import io
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile

import capstone
import elftools
from elftools.elf.elffile import ELFFile

from assemble import HERE, combine, debit
from replay import (RUSTC, FLAGS, elf, frame, instructions, location, need, normalized,
                    read_build, read_data, uw)
import debit_cases
import merge_cases

sys.path.insert(0, str(HERE.parent / 'RE-007-risk-writer-115'))
from build import deps

DEBIT, COMBINE, PAIR = 0x4204b80, 0x4205f50, 0x448b9d0
TARGETS = {
    DEBIT: (0x446c200, 0x446fcd7, '5store17h', 890, 197, 0xe890f0, 0xca6ed8, None),
    COMBINE: (0x3bec100, 0x3bec188, '7combine17h', 1656, 362, 0x12971bc, 0x103d604, 0x332558),
}
# The sites come from the target instructions, independently of rustc's RELA tables.
USES = {
    DEBIT: (
        (0x2f, 0x3cd25c0, '5entry'), (0x6a, 0x420adb0, 'perp_default_leverage'),
        (0x120, 0x3708e80, '12insert_entry'), (0x210, 0x4546900, '10insert_mut'),
        (0x28f, 0x4206f70, '6resize'), (0x2cb, 0x44831a0, '15update_leverage'),
        (0x2f6, 0x7c624d, 'message'), (0x2fd, 0x647dc88, 'location'),
        (0x308, 0x64df770, 'expect_failed'), (0x319, 0x64768a8, 'location'),
        (0x31f, 0x64df830, 'unwrap_failed'), (0x326, 0x7c89f5, 'message'),
        (0x32d, 0x6483ef8, 'location'), (0x338, 0x64df730, 'panicking5panic'),
        (0x355, 0x6483e50, 'location'), (0x369, 0x64e4ea8, 'overflow_event'),
    ),
    COMBINE: (
        (0x43, 0x39256a0, '13clone_subtree'), (0x61, 0x45802d0, '5clone'),
        (0x1be, 0x390eca0, '10dying_next'), (0x28c, 0x3ce5cf0, '6remove'),
        (0x2b9, PAIR, '4pair5merge'), (0x2d4, 0x3cd9410, '6insert'),
        (0x341, 0x64df4a0, '_rjem_sdallocx'), (0x367, 0x390eca0, '10dying_next'),
        (0x4b9, 0x390eca0, '10dying_next'), (0x57d, 0x3cd9410, '6insert'),
        (0x5c7, 0x64df4a0, '_rjem_sdallocx'), (0x5e7, 0x390eca0, '10dying_next'),
        (0x626, 0x646f278, 'location'), (0x62c, 0x64df830, 'unwrap_failed'),
        (0x642, 0x42311d0, 'Owned'), (0x651, 0x42311d0, 'Owned'),
        (0x65e, 0x42310f0, 'PairRow'), (0x666, 0x4233820, 'Account'),
        (0x66e, 0x63f0a50, '_Unwind_Resume'), (0x674, 0x64df4c0, 'panic_in_cleanup'),
    ),
}
SLOTS = {0x64df770: 0x1680bd0, 0x64df830: 0x1680c10, 0x64df730: 0x1680e60,
         0x64e4ea8: 0x4524e40, 0x64df4a0: 0x635de30, 0x64df4c0: 0x1680cab,
         0x64df6a0: 0x1680c30, 0x64df480: 0x6355830}
MESSAGES = {0x7c624d: b'Out of bounds access', 0x7c89f5: b'internal error: entered unreachable code'}
SYSROOT = '/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860'
LOC = {
    0x647dc88: ('base/src/l1_map/entry.rs', 64, 17, 'expect'),
    0x64768a8: ('l1/src/perp_meta.rs', 163, 38, 'unwrap'),
    0x6483ef8: ('l1/src/clearinghouse/clearinghouse.rs', 1970, 59, 'unreachable!'),
    0x6483e50: ('l1/src/qtys/impl_ntl.rs', 70, 1, 'overflow_event'),
    0x646f278: (SYSROOT + '/library/alloc/src/collections/btree/map.rs', 306, 46, None),
}


def check_target(t, image):
    for start, (caller, site, _, length, *_) in TARGETS.items():
        need(t.fde_extent(start) == length, 'extent')
        source = instructions(t.read(caller, t.fde_extent(caller)), caller)
        call, = [i for i in source if i.address == site]
        need(call.mnemonic == 'call' and call.imm_size == 4 and call.operands[0].imm == start,
             'direct caller')
        print('caller', hex(caller), hex(site), call.bytes.hex(), hex(start))
    rel = image.relative()
    need(rel[0x64efa28] == 0x5cad7b0 and t.fde_extent(0x5cad7b0) == 1439 and
         elf.sha(t.read(0x5cad7b0, 1439)) ==
         'fc2600274388c9ee5a7c1aec72fae9aebbb6dffb18ee91059e8b3679ec92d677',
         'Rust personality binding')
    print('CIE personality slot 0x64efa28 -> 0x5cad7b0', elf.sha(t.read(0x5cad7b0, 1439)))
    for slot, dst in SLOTS.items():
        need(rel[slot] == dst, 'dynamic slot')
        print('slot', hex(slot), hex(dst))
    for slot, (file, line, column, _) in LOC.items():
        n, ln, col = struct.unpack('<QII', elf.rodata(t, slot + 8, 16))
        need((elf.rodata(t, rel[slot], n), ln, col) == (file.encode(), line, column), 'target Location')
        print('Location', hex(slot), file, ln, col)
    # The resume edge enters .plt and has a JUMP_SLOT, not another Rust FDE.
    resume = 0x63f0a50
    jmp = t.blob[image.offset(resume):image.offset(resume)+6]
    need(jmp[:2] == b'\xff\x25' and resume + 6 + struct.unpack('<i', jmp[2:])[0] == 0x64ee178,
         'resume stub')
    e = ELFFile(io.BytesIO(t.blob))
    dyn = e.get_section_by_name('.rela.dyn')
    imports = {0x64df508: 'memcpy', 0x64df568: 'memmove'}
    observed = [(addr, kind, add, e.get_section(dyn['sh_link']).get_symbol(index).name)
                for addr, kind, add, index in image.relocations() if addr in imports]
    need(sorted(observed) == [(a, 6, 0, k) for a, k in imports.items()], 'copy imports')
    print('GLOB_DAT', [(hex(a), k) for a, k in imports.items()])
    plt = e.get_section_by_name('.rela.plt')
    r, = [r for r in plt.iter_relocations() if r['r_offset'] == 0x64ee178]
    need(r['r_info_type'] == 7 and r['r_addend'] == 0 and
         e.get_section(plt['sh_link']).get_symbol(r['r_info_sym']).name == '_Unwind_Resume',
         'resume import')
    print('resume', hex(resume), jmp.hex(), '0x64ee178 _Unwind_Resume')


def data_operand(t, path, symbol, dest, src):
    obj, section = read_data(path, symbol)
    if dest in MESSAGES:
        with obj.open('rb') as stream:
            message = ELFFile(stream).get_section_by_name(section).data()
        need(message == MESSAGES[dest] == elf.rodata(t, dest, len(message)), 'panic literal')
        return message.decode()
    file, ln, col = location(obj, section)
    token = LOC[dest][3]
    if token is None:
        need((file.decode(), ln, col) == LOC[dest][:3], 'BTreeMap location')
    else:
        name = 'map.rs' if dest == 0x647dc88 else 'store.rs'
        need(file == ('netting/' + name).encode(), 'source file')
        line = (src.parent / name).read_text().splitlines()[ln-1]
        need(line[col-1:].startswith(token), 'source token ' + line.strip())
    return [file.decode(), ln, col]


def resolve(code, fields, start, edges):
    placed = bytearray(code)
    for field, (at, dest, _) in zip(fields, edges, strict=True):
        need((field['offset'], field['width'], field['addend']) == (at, 4, -4)
             and placed[at:at+4] == bytes(4), 'unplaced RELA')
        struct.pack_into('<i', placed, at, dest - (start+at+4))
    return bytes(placed)


def references(t, start, path, fields, ins, src):
    uses = [i for i in ins if i.mnemonic == 'call' or 'rip' in i.op_str]
    pairs, answer = {}, []
    for op, f, (off, dest, role) in zip(uses, fields, USES[start], strict=True):
        name, kind = f['symbol'], f['kind']
        need(op.address + op.size == start + off + 4 and f['offset'] == off, 'field alignment')
        need(pairs.setdefault(name, dest) == dest, 'inconsistent binding')
        detail = None
        if role in ('location', 'message'):
            need(kind == 2 and op.mnemonic == 'lea', 'source data')
            detail = data_operand(t, path, name, dest, src)
        else:
            need(op.mnemonic == 'call' and role in name, 'call role ' + role + ' ' + name)
            need(kind == (9 if dest in SLOTS else 4), 'call kind')
        if kind == 4:
            need(op.imm_size == 4 and op.operands[0].imm == dest, 'direct call')
            if role != '_Unwind_Resume':
                need(t.fde_extent(dest) > 0, 'callee FDE')
        else:
            need('rip' in op.op_str and op.disp_size == 4 and op.disp_offset == op.size-4
                 and op.address + op.size + op.disp == dest, 'pc-relative destination')
        answer.append(dict(site=op.address, instruction=op.bytes.hex(), destination=dest, role=role,
                           data=detail, symbol=normalized(name)))
    return answer


def mutations(start, code, raw, rel):
    edges = USES[start]
    placed = resolve(code, rel, start, edges)
    need(placed == raw, 'resolved instruction fields')
    mask = {r['offset']+i for r in rel for i in range(4)}
    need(len(mask) == 4*len(rel), 'overlap')
    shape = elf.strip(rel)
    for i in range(len(raw)):
        bad = bytearray(raw)
        bad[i] ^= 1
        verdict = elf.bp.compare(code, bytes(bad), shape)
        need(bad != placed and verdict['relocation_qualified'] == (i in mask), 'mutation')
    for j, (off, dest, role) in enumerate(edges):
        shifted = list(edges)
        shifted[j] = (off, dest+1, role)
        need(resolve(code, rel, start, shifted) != raw, 'destination shift')
        bad = [dict(r) for r in rel]
        bad[j]['addend'] = -3
        try:
            resolve(code, bad, start, edges)
        except ValueError as err:
            need(str(err) == 'unplaced RELA', 'bad addend failure')
        else:
            raise ValueError('accepted invalid addend')
    print('rejected', len(raw), 'byte edits,', len(edges), 'destination shifts and bad addends')


def unwind(node, start, path, symbol, offset):
    _, _, _, length, _, addr, cie, lsda = TARGETS[start]
    obj = uw.Object(path.read_bytes())
    (_, sec, pos, size), = [item for item in obj.functions() if symbol in item[0]]
    need(size == length and pos == 0, 'STT_FUNC boundary')
    compiled, target = obj.frame(sec, pos), node.frame(start)
    need(not uw.differences(compiled, target), str({k:(compiled[k],target[k]) for k in uw.differences(compiled,target)}))
    need(node.fdes[start] == dict(fde=addr, cie=cie, start=start, end=start+size, lsda=lsda),
         'target FDE')
    ix, lo, hi, (header, info), back = obj._sites[sec, pos]
    raw = obj.section(ix)[lo:hi]
    size = 84 if lsda else 80
    need(info['augmentation'] == ('zPLR' if lsda else 'zR'), 'CIE augmentation')
    need(len(raw) == size and struct.unpack_from('<IIII', raw) == (size-4, lo+4-back, 0, length),
         'FDE header')
    fields = obj.relocations(ix)
    need(sorted(p-lo for p in fields if lo <= p < hi) == ([8, 17] if lsda else [8]) and
         obj.place(fields[lo+8]) == (sec, pos), 'FDE code field')
    placed = bytearray(raw)
    struct.pack_into('<Ii', placed, 4, addr+4-cie, start-addr-8)
    table = b''
    if lsda:
        need(node.cies[cie]['personality_slot'] == 0x64efa28 and
             target['personality'] == 'rust_eh_personality', 'CIE personality linkage')
        ex, at = obj.place(fields[lo+17])
        need(at == 0 and not obj.relocations(ex) and raw[16:21] == b'\x04' + bytes(4),
             'LSDA operand')
        table = obj.section(ex)
        n = node._offset('.gcc_except_table', lsda)
        need(len(table) == 60 and table == node.data[n:n+60], 'exception table')
        struct.pack_into('<i', placed, 17, lsda-addr-17)
    else:
        need(header == node._record_bytes(cie), 'CIE')
    need(placed == node._record_bytes(addr), 'placed FDE')
    for source, target_bytes, address in [(placed, node._record_bytes(addr), addr),
                                          (table, node.data[n:n+60] if lsda else b'', lsda)]:
        for j in range(len(source)):
            bad = bytearray(source)
            bad[j] ^= 1
            need(not elf.bp.compare_data(bytes(bad), target_bytes, [], {}, address)['raw_equal'],
                 'unwind byte control')
    report = dict(address=addr, size=size, source_offset=offset, body_sha256=elf.sha(placed),
                  cie=cie, lsda=lsda, object_hex=raw.hex(), compiled=compiled, target=target)
    if table:
        report['lsda_sha256'] = elf.sha(table)
    return bytes(placed), table, report


def build_graph(src, args, out, opts):
    out.mkdir()
    cmd = [*RUSTC, src, *args, *opts, '--out-dir', out]
    subprocess.run(cmd, check=True, env=dict(os.environ, RISK_ALLOCATOR=str(src.parent/'allocator.rs')))
    return read_build(out, 'store')


def section(graph, fragment):
    name, = [s for s in graph if fragment in s]
    return name, *graph[name]


def helper_reports(t, node, first, second, fields, uses):
    reports = {}
    for r, row in zip(fields, uses, strict=True):
        name = r['symbol'].removeprefix('.text.')
        dest = row['destination']
        if r['kind'] != 4 or name not in first or dest in reports:
            continue
        code, rel, path = first[name]
        need((code, rel) == second[name][:2], 'helper builds')
        n = t.fde_extent(dest)
        target = t.read(dest, n)
        record = dict(start=dest, name=normalized(name), source_length=len(code), target_length=n,
                      source_body_sha256=elf.sha(code), target_body_sha256=elf.sha(target),
                      unwind_differences=uw.differences(frame(path, name), node.frame(dest)))
        if len(code) == n:
            record.update(elf.bp.compare(code, target, elf.strip(rel)))
            print('helper object', code.hex())
            print('helper target', target.hex())
        print('callee', hex(dest), normalized(name), n, len(code),
              record.get('relocation_qualified', 'different length'), record['unwind_differences'])
        if dest == PAIR:
            prior = HERE.parent/'RE-007-risk-merge-115'
            need(record['relocation_qualified'] and not record['unwind_differences']
                 and target == (prior/'placed.bin').read_bytes(), 'pair merge')
            sites = (0x648ba68, 0x648bb70, 0x648b9d8, 0x648b9c0, 0x648b9c0, 0x648b9c0)
            for r0, r1, site in zip(rel[::2], rel[1::2], sites, strict=True):
                file, line, col = location(*read_data(path, r0['symbol']))
                need((r0['kind'], r1['kind']) == (2, 9) and 'overflow_event' in r1['symbol'],
                     'pair event operands')
                need((file.decode(), line, col) == {
                    0x648ba68: ('l1/src/qtys/impl_ntl.rs', 26, 1),
                    0x648bb70: ('l1/src/qtys/impl_sz.rs', 9, 1),
                    0x648b9d8: ('l1/src/qtys/mod.rs', 832, 1),
                    0x648b9c0: ('l1/src/qtys/mod.rs', 834, 1),
                }[site], 'pair location order')
            edges = [(r['offset'], 0x64e4ea8 if j % 2 else sites[j//2], '')
                     for j, r in enumerate(rel)]
            need(resolve(code, rel, dest, edges) == target, 'pair event placement')
        reports[dest] = record
    return list(reports.values())


def inspect(t, node, start, src, first, second, cursor, fde_cursor):
    _, _, selector, size, nins, *_ = TARGETS[start]
    name, code, fields, obj = section(first, selector)
    name2, code2, refs, obj2 = section(second, selector)
    need((name, code, fields) == (name2, code2, refs), 'repeated function')
    raw = t.read(start, size)
    ins = instructions(raw, start)
    need(len(ins) == nins and len(code) == len(raw), 'instruction or symbol extent')
    uses = references(t, start, obj, fields, ins, src)
    need(uses == references(t, start, obj2, refs, ins, src), 'references')
    frame_data = unwind(node, start, obj, name, fde_cursor)
    need(frame_data == unwind(node, start, obj2, name, fde_cursor), 'second unwind')
    placed, table, fde = frame_data
    metrics = elf.bp.compare(code, raw, elf.strip(fields))
    need(metrics['relocation_qualified'], 'body')
    print(hex(start), normalized(name), len(code), 'bytes', nins, 'instructions')
    print('object', code.hex())
    print('target', raw.hex())
    print('RELA', len(fields), 'raw', metrics['raw_equal_bytes'], 'outside', metrics['non_relocation_bytes'])
    print('FDE', hex(fde['address']), fde['object_hex'], placed.hex())
    if table:
        print('LSDA', hex(fde['lsda']), table.hex())
    for use in uses:
        print(hex(use['site']), use['instruction'], hex(use['destination']), use['role'], use['data'])
    helpers = helper_reports(t, node, first, second, fields, uses)
    mutations(start, code, raw, fields)
    rec = dict(start=start, end=start+size, instructions=nins, source_offset=cursor, source_length=size,
               source_symbol=normalized(name), source_body_sha256=elf.sha(code),
               target_body_sha256=elf.sha(raw), fde=fde, helpers=helpers, bindings=uses,
               relocations=elf.resolve([dict(r, symbol=normalized(r['symbol'])) for r in fields], raw, start),
               **metrics)
    return rec, code, placed, table


def reduced_graph(t, node, folder, args):
    # Dropping the surrounding position model keeps the symbol match but
    # changes the associated unwind bytes. Keep this control outside coverage.
    src = combine(folder/'reduced', minimal=True)
    graph = build_graph(src, args, src.parent/'probe',
                        [*FLAGS[:3], '--remap-path-prefix', f'{src.parent}=netting'])
    sym, code, fields, obj = section(graph, '7combine17h')
    raw = t.read(COMBINE, t.fde_extent(COMBINE))
    need(len(code) == len(raw), 'reduced extent')
    check = elf.bp.compare(code, raw, elf.strip(fields))
    other, target = frame(obj, sym), node.frame(COMBINE)
    delta = uw.differences(other, target)
    print('reduced graph', len(code), check['relocation_qualified'], delta,
          other['cfa'].hex(), target['cfa'].hex())
    print('reduced object', code.hex())
    need(check['relocation_qualified'] and delta == ['cfa'], 'reduced graph control')
    return dict(start=COMBINE, source_body_sha256=elf.sha(code), unwind_differences=delta,
                source_frame=other, fixture='map only', **check)


def fixtures(src, start, args, stream):
    if start == COMBINE:
        for name in ('collection.rs', 'merge.rs', 'book.rs'):
            shutil.copyfile(Path('src/node115-position-transition/src')/name, src.parent/name)
    driver = HERE/('debit_fixture.rs' if start == DEBIT else 'merge_fixture.rs')
    program = src.read_text() + '\n' + driver.read_text()
    test = src.parent/'driver.rs'
    exe = src.parent/'check'

    def compile_fixture(text):
        test.write_text(text)
        subprocess.run([*RUSTC, test, *args, '--cfg', 'replay', '-A', 'warnings', '-o', exe], check=True)

    print('fixture', *RUSTC, '<driver> <locked dependencies> --cfg replay -A warnings -o <exe>', flush=True)
    compile_fixture(program)
    subprocess.run([exe], input=stream, check=True)
    # Each variant still compiles. Require a fixture assertion to fail.
    if start == DEBIT:
        mutations = [('row.leverage.mode != 1', 'row.leverage.mode as u8 != 1'),
                     ('balance.saturating_sub(charge)', 'balance.wrapping_sub(charge)')]
    else:
        mutations = [('mark_size(old, p.size,', 'mark_size(p.size, p.size,'),
                     ('mark_size(0, p.size,', 'mark_size(p.size, p.size,')]
    for token, change in mutations:
        need(program.count(token) == 1, 'mutation anchor')
        compile_fixture(program.replace(token, change))
        res = subprocess.run([exe], input=stream, capture_output=True)
        need(res.returncode == 101, 'fixture accepted ' + change)
        print('rejected Rust variant', token, '->', change)


def main():
    need(sys.argv[1:] in ([], ['--write']), 'usage: prove.py [--write]')
    print('RE-007 #3916 Linux x86-64 node #115', elf.TARGET_SHA256)
    print('Python', sys.version.split()[0], 'pyelftools', elftools.__version__, 'capstone', capstone.__version__)
    version = subprocess.check_output(['rustc', '+1.95.0', '-vV'], text=True)
    need('host: x86_64-unknown-linux-gnu' in version and SYSROOT[7:] in version, 'toolchain')
    print(version.strip())
    sysroot = subprocess.check_output(['rustc', '+1.95.0', '--print', 'sysroot'], text=True).strip()
    t = elf.Target()
    image, node = debit_cases.x.Image(t.blob), uw.Image(t.blob, uw.TARGET_NAMES)
    check_target(t, image)
    stream = debit_cases.check(image)
    debit_cases.controls(image)
    merge_stream = merge_cases.check(image)
    bodies, frames, tables = bytearray(), bytearray(), bytearray()
    reports = []
    Path('work').mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir='work') as root:
        folder = Path(root).resolve()
        args = deps(Path(os.environ.get('HOLDINGS_CACHE', root)).resolve())
        for start in (DEBIT, COMBINE):
            src = debit(folder/'debit') if start == DEBIT else combine(folder/'combine')
            flags = FLAGS if start == DEBIT else FLAGS[:3]
            print('twice', *RUSTC, '<store.rs> <locked dependencies>', *flags,
                  '--remap-path-prefix <model>=netting --remap-path-prefix <model>/arithmetic=l1/src/qtys',
                  '--remap-path-prefix <sysroot>/lib/rustlib/src/rust=' + SYSROOT, '--out-dir <out>', flush=True)
            opts = [*flags, '--remap-path-prefix', f'{src.parent}=netting',
                    '--remap-path-prefix', f'{src.parent}/arithmetic=l1/src/qtys',
                    '--remap-path-prefix', f'{sysroot}/lib/rustlib/src/rust={SYSROOT}']
            graphs = [build_graph(src, args, src.parent/label, opts) for label in ('a', 'b')]
            report, code, fde, table = inspect(t, node, start, src, *graphs, len(bodies), len(frames))
            reports.append(report)
            bodies += code
            frames += fde
            tables += table
            fixtures(src, start, args, stream if start == DEBIT else merge_stream)
        control = reduced_graph(t, node, folder, args)
    result = dict(target_sha256=elf.TARGET_SHA256, records=reports, reduced=control,
                  debit_stream_sha256=elf.sha(stream),
                  merge_stream_sha256=elf.sha(merge_stream))
    for name, raw in [('body.bin', bodies), ('frames.bin', frames), ('exceptions.bin', tables),
                      ('records.json', (json.dumps(result, indent=2, default=bytes.hex, sort_keys=True)+'\n').encode())]:
        if '--write' in sys.argv:
            (HERE/name).write_bytes(raw)
        need((HERE/name).read_bytes() == raw, 'drift ' + name)
        print(name, elf.sha(raw))


if __name__ == '__main__':
    main()
