"""Static RE-006 #3915 comparison. Run from checkout root, Python 3.12."""
import hashlib
import io
import json
import os
from pathlib import Path
import struct
import subprocess as sp
import sys
import tempfile

import capstone
import elftools
from elftools.elf.elffile import ELFFile

sys.path.insert(0, 'tools')
import byte_progress

D = Path(__file__).resolve().parent.relative_to(Path.cwd())
NODE = Path('artifacts/node/115/hl-node')
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
LLVM = Path(sp.check_output(['rustc', '+1.95.0', '--print', 'sysroot'], text=True).strip()) / 'lib/rustlib/x86_64-unknown-linux-gnu/bin'
CS = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
CS.detail = True
# Selector, selector FDE, constructor, constructor FDE, vector consumer.
CASES = [
    (0x59130b0, 0xfb4a24, 0x5346fe0, 0x13450a0, 0x5b84420),
    (0x5913270, 0xfb4a60, 0x5346be0, 0x1344ff0, 0x5b84420),
    (0x59130b0, 0xfb4a24, 0x53483d0, 0x13453a4, 0x5b712f0),
    (0x5913270, 0xfb4a60, 0x5346040, 0x1344ddc, 0x5ba2d60),
]


def sha(b):
    return hashlib.sha256(b).hexdigest()


def check(ok, why):
    if not ok:
        raise ValueError(why)


def symbols(path):
    obj = ELFFile(io.BytesIO(path.read_bytes()))
    tab = obj.get_section_by_name('.symtab')
    for s in tab.iter_symbols():
        if 'BTreeSet' in s.name and 'FromIterator' in s.name and s['st_info']['type'] == 'STT_FUNC':
            sec = obj.get_section(s['st_shndx'])
            check(s['st_value'] == 0 and s['st_size'] == sec.data_size, 'symbol extent')
            yield obj, tab, s, sec


def compile_sets(tmp):
    sp.run(['cargo', '+1.95.0', 'rustc', '--manifest-path', D/'Cargo.toml', '-j2',
            '--offline', '--locked', '--release', '--lib', '--target-dir', tmp,
            '--', '-Csave-temps', '-Crelocation-model=pie'], check=True,
           env=dict(os.environ, RUSTFLAGS='-Cllvm-args=-inline-threshold=80'))
    obj, = [p for p in tmp.glob('release/deps/state-*.state*.rcgu.o') if list(symbols(p))]
    sizes = sorted(s['st_size'] for _, _, s, _ in symbols(obj))
    print('stock ThinLTO sizes', sizes)
    check(sizes == [335, 356], 'baseline')
    src = sp.check_output([LLVM/'llvm-dis', obj.with_suffix('.thin-lto-after-pm.bc'), '-o', '-'], text=True)
    latch = '  br i1 %48, label %50, label %29\n'
    check(src.count(latch) == 2, 'insertion latch')
    src = src.replace(latch, latch.rstrip()+', !llvm.loop !9000\n')
    src += '!9000 = distinct !{!9000, !9001}\n!9001 = !{!"llvm.loop.unroll.count", i32 2}\n'
    ir = sp.check_output([LLVM/'opt', '-S', '-passes=loop-unroll,instcombine', '-o', '-'],
                         input=src, text=True)
    # Strength reduction. Carry the previous element address, not the element.
    # Check the induction recurrence in both functions before rewriting.
    init = '  %.unr = phi ptr [ %28, %26 ], [ %45, %.prol.loopexit.unr-lcssa ]'
    prev = '  %49 = getelementptr inbounds i8, ptr %48, i64 -8'
    for line in [init, prev, '%28 = getelementptr inbounds nuw i8, ptr %21, i64 8',
                 '%45 = getelementptr inbounds nuw i8, ptr %21, i64 16',
                 '%48 = phi ptr [ %.unr, %.new ], [ %81, %80 ]',
                 '%65 = getelementptr inbounds nuw i8, ptr %48, i64 8',
                 '%81 = getelementptr inbounds nuw i8, ptr %48, i64 16']:
        check(ir.count(line+'\n') == 2, 'induction: '+line)
    ir = ir.replace(init, init+'\n  %previous = phi ptr [ %21, %26 ], [ %28, %.prol.loopexit.unr-lcssa ]')
    ir = ir.replace(prev, '  %49 = phi ptr [ %previous, %.new ], [ %65, %80 ]')
    sp.run([LLVM/'opt', '-passes=verify', '-disable-output'], input=ir, text=True, check=True)
    path = tmp/'sets.o'
    sp.run([LLVM/'llc', '-O3', '-filetype=obj', '-function-sections', '-relocation-model=pic',
            '-o', path], input=ir, text=True, check=True)
    result = {}
    for obj, tab, sym, sec in symbols(path):
        rel = obj.get_section_by_name('.rela'+sec.name)
        check(rel['sh_info'] == sym['st_shndx'], 'relocation section')
        rows = [dict(offset=r['r_offset'], kind=r['r_info_type'], width=4,
                     addend=r['r_addend'], symbol=tab.get_symbol(r['r_info_sym']).name)
                for r in rel.iter_relocations()]
        result[sec.data_size] = sec.data(), sym.name, rows
    check(sorted(result) == [468, 489], 'codegen')
    return result


def body(elf, va, size, fde):
    frame = elf.get_section_by_name('.eh_frame')
    elf.stream.seek(frame['sh_offset'] + fde - frame['sh_addr'])
    cie, delta, length = struct.unpack('<IiI', elf.stream.read(16)[4:])
    check(fde+4-cie in (0x103d604, 0xca6ed8) and
          (fde+8+delta, length) == (va, size), 'FDE')
    text = elf.get_section_by_name('.text')
    offset = va - text['sh_addr']
    check(0 <= offset <= text.data_size-size, '.text')
    elf.stream.seek(text['sh_offset'] + offset)
    return elf.stream.read(size)


def calls(raw, va):
    decoded = list(CS.disasm(raw, va))
    check(sum(i.size for i in decoded) == len(raw), 'decode')
    result = {}
    for i in decoded:
        if i.mnemonic != 'call':
            continue
        op = i.operands[0]
        if op.type == capstone.CS_OP_IMM:
            result[i.address-va+1] = (4, op.imm)
        else:
            check(op.mem.base == capstone.x86.X86_REG_RIP, 'call mode')
            result[i.address-va+2] = (41, i.address+i.size+op.mem.disp)
    return result


def compare(src, dst, va, rows, collector):
    check(len(src) == len(dst), 'length')
    links = calls(dst, va)
    expect = [('SpecFromIter', 4, collector), ('bulk_build_from_sorted_iter', 4, 0x51d18c0),
              ('_rjem_sdallocx', 41, 0x64df4a0), ('driftsort_main', 41, 0x64e4df0),
              ('_rjem_sdallocx', 41, 0x64df4a0), ('_Unwind_Resume', 4, 0x63f0a50)]
    if len(src) == 468:
        expect.insert(0, ('memcpy', 41, 0x64df508))
    check(len(rows) == len(links) == len(expect), 'call count')
    for r, (name, kind, dest) in zip(rows, expect):
        check(name in r['symbol'] and r['kind'] == kind and r['addend'] == -4
              and links.get(r['offset']) == (kind, dest), 'binding')
    stats = byte_progress.compare(src, dst, rows)
    check(stats['relocation_qualified'], 'non-call mismatch')
    return stats['raw_difference_offsets'], links


def flip(b, pos):
    return b[:pos]+bytes([b[pos]^1])+b[pos+1:]


def main():
    check(sha(NODE.read_bytes()) == SHA, 'node digest')
    print('RE-006 #3915', SHA, 'python', sys.version.split()[0], 'capstone', capstone.__version__,
          'pyelftools', elftools.__version__)
    print(sp.check_output(['rustc', '+1.95.0', '-V'], text=True).strip())
    with tempfile.TemporaryDirectory(dir='work') as tmp:
        built = compile_sets(Path(tmp))
    records, windows, blob = [], [], b''
    with NODE.open('rb') as f:
        elf = ELFFile(f)
        for selector, sfde, va, fde, collector in CASES:
            primary = collector == 0x5b84420
            site = 0xbe if primary else 0x19f
            check(calls(body(elf, selector, 433, sfde), selector)[site] == (4, va), 'caller')
            src, symbol, rows = built[489 if primary else 468]
            dst = body(elf, va, len(src), fde)
            diffs, links = compare(src, dst, va, rows, collector)
            print(hex(selector+site-1), '->', hex(va), 'FDE', hex(fde), 'raw',
                  len(src)-len(diffs), '/', len(src), 'outside RELA', len(src)-4*len(rows), 'equal')
            print('raw differences', diffs)
            print('call fields', ' '.join(f'{i:#x}->{d:#x}' for i, (_, d) in links.items()))
            for args, reason in [
                    ((src[:-1], dst, rows), 'length'),
                    ((src, dst, rows[:-1]), 'call count'),
                    ((flip(src, src.index(bytes.fromhex('4983ff15'))+3), dst, rows), 'non-call mismatch'),
                    ((src, flip(dst, rows[0]['offset']), rows), 'binding')]:
                try:
                    compare(args[0], args[1], va, args[2], collector)
                except ValueError as exc:
                    check(str(exc) == reason, str(exc))
                else:
                    raise ValueError('control accepted')
            print('rejected truncation, missing RELA, cutoff 21->20, changed destination')
            records.append(dict(start=va, symbol=symbol, relocations=rows))
            mode = 'primary' if primary else 'combined'
            windows.append(dict(id=f'node115-ob-cancel-set-{va:x}', target='node115',
                component='orderbook', dependency='rust-alloc',
                label=f'Book {mode} cancellation IDs BTreeSet::from_iter ({va:#x})',
                start=va, end=va+len(src), target_body_sha256=sha(dst),
                source_kind='Rust 1.95.0 ThinLTO + LLVM 22 loop hint and pointer strength reduction',
                boundary_basis='Complete .text FDE and selector call versus full unplaced STT_FUNC',
                source=dict(path=str(D/'bodies.bin'), encoding='binary', offset=len(blob),
                            length=len(src), body_sha256=sha(src)),
                evidence=str(D/'README.md'),
                relocations=dict(path=str(D/'records.json'), pointer=['records', len(records)-1, 'relocations'])))
            blob += src
    for record, window in zip(records, windows, strict=True):
        source = window["source"]
        record.update(start=window["start"], end=window["end"],
                      source_offset=source.get("offset", 0),
                      source_body_sha256=source["body_sha256"])
    for name, data in [('bodies.bin', blob), ('records.json', dict(target_sha256=SHA, records=records)),
                       ('candidates.json', dict(schema_version=1, windows=windows))]:
        raw = data if isinstance(data, bytes) else (json.dumps(data, indent=2, sort_keys=True)+'\n').encode()
        if sys.argv[1:] == ['--write']:
            (D/name).write_bytes(raw)
        else:
            check((D/name).read_bytes() == raw, name)


if __name__ == '__main__':
    main()
