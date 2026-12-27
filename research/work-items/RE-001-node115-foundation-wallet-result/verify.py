"""RE-001: wallet result, diagnostic field widths and unwind paths in node #115."""
import argparse
import json
from pathlib import Path
import runpy
import struct

import capstone

HERE = Path(__file__).resolve().parent
owned = runpy.run_path(str(HERE.parent/'RE-001-node115-foundation-lock-owned/verify.py'))
from abci_greeting_115 import eh_frame_records, parse_lsda, sections
from bole_rate115 import SHA256, load_image
from byte_progress import compare, digest, require, summarize

read, fields, destination = (owned[k] for k in ('read', 'fields', 'destination'))
WALLET, CHOICE, ASSERT = 0x1588750, 0x168be60, 0x5cae530
DEBUG = {
    0x1534160: (0x63fd8f0, 0x63fd910, 0x15eb770),
    0x2d48580: (0x6450380, 0x64525a8, 0x24a6c50),
    0x4fb3660: (0x649fc90, 0x649fcb0, 0x56161b0),
    0x53d4eb0: (0x64a8008, 0x64a8028, 0x56161b0),
    0x5aa77b0: (0x64ba5d0, 0x64ba5b0, 0x56161b0),
}
BINDINGS = {
    WALLET: [
        (84, 4, 'try_sign_prehashed_rfc6979', 0x15f7d90),
        (201, 9, '6subtle9black_box17', 0x64e0bb0),
        (392, 2, 'anon.', 0x46a63c),
        (399, 2, 'anon.', 0x6402e28),
        (414, 9, '13assert_failed17', 0x64e1398),
        (439, 2, '.rodata.', 0x468466),
        (446, 2, '.data.rel.ro.', 0x63ff158),
        (453, 2, '.data.rel.ro.', 0x63ff108),
        (469, 9, 'unwrap_failed', 0x64df6a0),
        (484, 4, 'drop_in_place$LT$driver..Failure', 0x158bca0),
        (492, 4, '_Unwind_Resume', 0x63f0a50),
        (498, 9, 'panic_in_cleanup', 0x64df4c0),
    ],
    CHOICE: [],
    ASSERT: [(32, 2, '.data.rel.ro.', 0x64c44e0), (47, 9, 'assert_failed_inner', 0x64e1810)],
}
SLOTS = {0x64e0bb0: CHOICE, 0x64e1398: ASSERT, 0x64df6a0: 0x1680c30,
         0x64df4c0: 0x1680cab, 0x64e1810: 0x1680d35}


def inputs(directory):
    # Cargo puts the crate hash before the first dot in each object name.
    index, symbols = {}, {}
    for path in sorted(directory.glob('driver-*.rcgu.o')):
        b = owned['release']['Build'](path.read_bytes())
        for (name, sec, v), (_, info, _, _, _, size) in zip(
                b.symbols, struct.iter_unpack('<IBBHQQ', b.data['.symtab']), strict=True):
            if name and sec:
                symbols[name] = b, sec, v
                if info & 15 == 2 and sec.startswith('.text.') and not v and size == len(b.data[sec]):
                    index[name] = b, sec
    return index, symbols


def debug_targets(im, refs):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    out = []
    for a, (scalar, byte, fmt) in DEBUG.items():
        data = read(im, a, im.exact_fde(a)[1]-a)
        targets = [op.address+op.size+m.mem.disp for op in md.disasm(data, a)
                   if op.mnemonic == 'lea' for m in op.operands if m.type == capstone.CS_OP_MEM
                   and m.mem.base == capstone.x86.X86_REG_RIP]
        require(len(data) == (263 if a == 0x1534160 else 260) and
                [read(im, t, n) for t, n in zip(targets[:6], (9, 1, 0, 1, 1, 0), strict=True)]
                == [b'Signature', b'r', b'', b's', b'v', b''] and
                targets[2] == scalar and targets[5] == byte, 'field order')
        require(read(im, scalar+8, 16) == struct.pack('<QQ', 32, 8) and
                refs[scalar+24] == 0x5bb78e0 and refs[byte+24] == fmt and
                read(im, byte+8, 16) == struct.pack('<QQ', 8, 8), 'field vtables')
        require(im.exact_fde(fmt)[1] == fmt+304 and read(im, fmt, 4).hex() == '50488b07' and
                read(im, fmt+31, 3).hex() == '0fb608', 'dereference one byte')
        out.append(dict(start=a, body_sha256=digest(data), scalar_vtable=scalar, v_vtable=byte,
                        byte_formatter=fmt, formatter_sha256=digest(read(im, fmt, 304))))
    thunk = read(im, 0x5bb78e0, 6)
    require(thunk[:2] == b'\xff\x25' and
            refs[0x5bb78e6+struct.unpack('<i', thunk[2:])[0]] == 0x5bb7a30, 'U256 Display')
    return out


def data_binding(im, refs, obj, symbols, label, addr):
    name, sec, base = label
    if not sec:
        obj, sec, base = symbols[name]
    data = obj.data[sec][base:]
    ops = list(obj.operands(sec))
    if addr in (0x46a63c, 0x468466):
        expected = b'\x01' if addr == 0x46a63c else b'called `Result::unwrap()` on an `Err` value'
        require(not ops and data == expected == read(im, addr, len(expected)), 'literal')
        return dict(literal_hex=data.hex())
    if addr in (0x6402e28, 0x63ff108):
        (offset, k, delta, (_, path, i)), = ops
        _, size, line, column = struct.unpack('<QQII', data)
        source = obj.data[path][i+delta:i+delta+size].decode()
        loc = im.location(addr, refs)
        require((offset, k) == (0, 1), 'source location pointer')
        if addr == 0x6402e28:
            require(source.endswith('/subtle-2.6.1/src/lib.rs') and
                    loc[0].endswith('/z_vendor/subtle/src/lib.rs') and
                    (line, column) == loc[1:] == (701, 9), 'choice site')
        else:
            require(source == 'driver.rs' and loc == ('base/src/wallet.rs', 31, 66) and
                    (HERE/source).read_text().splitlines()[line-1][column-1:].startswith('unwrap()'),
                    'wallet site')
        return dict(target_location=loc, source_line=line, source_column=column)
    if addr == 0x63ff158:
        expected = [(0, 'drop_in_place$LT$driver..Failure', 0x158bca0),
                    (24, 'driver..Failure$u20$as$u20$core..fmt..Debug', 0x158fb90)]
        size = 40
    else:
        require(addr == 0x64c44e0, 'assert vtable')
        expected = [(24, '$RF$T$u20$as$u20$core..fmt..Debug', 0x5cae400)]
        size = 8
    require(len(data) == 32 and data[8:24] == read(im, addr+8, 16) ==
            struct.pack('<QQ', size, 8), 'layout')
    for (offset, k, d, (sym, _, _)), (pos, token, dest) in zip(ops, expected, strict=True):
        require((offset, k, d) == (pos, 1, 0) and token in sym and refs[addr+pos] == dest, 'vtable')
    return dict(size=size, alignment=8, pointers=[t[2] for t in expected])


EXPECTED_VALIDATION_TXT_EXACT = ['rustc 1.95.0 (59807616e 2026-04-14)', 'binary: rustc', 'commit-hash: 59807616e1fa2540724bfbac14d7976d7e4a3860', 'commit-date: 2026-04-14', 'host: x86_64-unknown-linux-gnu', 'release: 1.95.0', 'LLVM version: 22.1.2', 'build a', 'Five Signature field tables, 36 unwind bytes, 15 changes and 14 redirects checked.', "{'bytes': 564, 'raw_equal_bytes': 513, 'relocation_bytes': 56, 'non_relocation_bytes': 508, 'equal_non_relocation_bytes': 508, 'windows': 3, 'raw_equal_windows': 1, 'relocation_qualified_windows': 3}", 'Excluded 0x15f7d90: 1167 versus 1413', 'Excluded 0x158bca0: 90 versus 302', 'test log_settings::signature_tests::scalar_decimal_and_recovery_byte_debug ... ok', 'test log_settings::signature_tests::wallet_result_layout ... ok', 'test tests::recovery_range_and_error_layout ... ok', 'test tests::compare_decimal_and_byte_fields ... ok', 'test result: ok. 4 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s', 'build b', 'Five Signature field tables, 36 unwind bytes, 15 changes and 14 redirects checked.', "{'bytes': 564, 'raw_equal_bytes': 513, 'relocation_bytes': 56, 'non_relocation_bytes': 508, 'equal_non_relocation_bytes': 508, 'windows': 3, 'raw_equal_windows': 1, 'relocation_qualified_windows': 3}", 'Excluded 0x15f7d90: 1167 versus 1413', 'Excluded 0x158bca0: 90 versus 302', 'test log_settings::signature_tests::scalar_decimal_and_recovery_byte_debug ... ok', 'test log_settings::signature_tests::wallet_result_layout ... ok', 'test tests::recovery_range_and_error_layout ... ok', 'test tests::compare_decimal_and_byte_fields ... ok', 'test result: ok. 4 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s', 'src/node115-base', 'test log_settings::signature_tests::scalar_decimal_and_recovery_byte_debug ... ok', 'test log_settings::signature_tests::wallet_result_layout ... ok', 'test result: ok. 46 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.13s', 'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s', 'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s', 'test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.04s', 'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.03s', 'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.50s', 'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.03s', 'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s', 'test result: ok. 5 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.07s', 'test result: ok. 5 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.04s', 'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.04s', 'test result: ok. 14 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.03s', 'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.06s', 'test result: ok. 4 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.08s', 'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 4 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 4 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s', 'test result: ok. 11 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.12s', 'test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.02s', 'test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.05s', 'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.44s', 'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.06s', 'test result: ok. 5 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.24s', 'test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.03s', 'test result: ok. 6 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s', 'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s', 'test result: ok. 4 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s', 'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s', 'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.19s', 'test result: ok. 4 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 6 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.05s', 'test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s', 'test result: ok. 4 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.03s', 'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.06s', 'test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s']

def validation_txt_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_VALIDATION_TXT_EXACT else 'validation.txt'


def verify(im, directory):
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if validation_txt_exact_mismatch(open(_exact_dir / 'validation.txt').read().splitlines()):
        raise AssertionError('validation.txt exact mismatch')
    index, symbols = inputs(directory)
    refs = im.relative()
    fmt = debug_targets(im, refs)
    require(refs[0x64e1390] == WALLET and read(im, 0x278621d, 6).hex() == 'ff156db1d503' and
            read(im, 0x2786243, 5).hex() == '410f114748', 'output extent at caller')
    require(read(im, 0x15f801e, 4).hex() == 'c6404002' and
            read(im, 0x15f82ae, 8).hex() == 'c640400144886041', 'producer result tags')
    secs = sections(im.blob)
    frames = {f['start']: f for f in eh_frame_records(im.blob, secs)[1] if f['start'] in BINDINGS}
    rows, raw, gaps = [], bytearray(), []
    for a, token, method, dep, controls in [
            (WALLET, '6driver3run17', 'wallet prehash result', None, [10, 30, 75, 104, 112, 222, 269, 276, 367, 425]),
            (CHOICE, '6subtle9black_box17', 'subtle 2.6.1 Choice barrier', 'vendored-crates', [4, 9]),
            (ASSERT, '_ZN4core9panicking13assert_failed17', 'u8 assertion', 'rust-core', [9, 22, 38])]:
        name, = [n for n in index if token in n]
        obj, sec = index[name]
        body = obj.data[sec]
        end = im.exact_fde(a)[1]
        linked = read(im, a, end-a)
        masks = fields(obj, sec)
        metrics = compare(body, linked, masks)
        require(metrics['relocation_qualified'], hex(a))
        bindings = []
        for mask, (pos, k, d, label), (offset, kind, role, dest) in zip(
                masks, obj.operands(sec), BINDINGS[a], strict=True):
            require((pos, k, d) == (offset, kind, -4) and role in label[0] and
                    destination(a, linked, mask) == dest, 'operand '+str(pos))
            rec = dict(offset=pos, symbol=label[0], destination=dest)
            if k == 2:
                rec.update(data_binding(im, refs, obj, symbols, label, dest))
            if k == 9:
                require(refs[dest] == SLOTS[dest], 'slot')
                rec['resolved'] = refs[dest]
            if dest in (0x15f7d90, 0x158bca0):
                fn = label[0].removeprefix('.text.')
                other, key = index[fn]
                code = other.data[key]
                size = im.exact_fde(dest)[1]-dest
                require(len(code) != size, 'review helper')
                gaps.append(dict(start=dest, symbol=fn, source_hex=code.hex(), relocations=fields(other, key),
                                 target_size=size, target_body_sha256=digest(read(im, dest, size))))
            bad = bytearray(linked)
            bad[pos] ^= 1
            require(destination(a, bad, mask) != dest, 'redirect')
            bindings.append(rec)
        for pos in controls:
            bad = bytearray(linked)
            bad[pos] ^= 1
            require(not compare(body, bad, masks)['relocation_qualified'], 'mutation')
        frame = frames[a]
        unwind = None
        if a == WALLET:
            key = '.gcc_except_table.'+name
            table = obj.data[key]
            regions = [[e['start']-a, e['end']-a, e['landing'] and e['landing']-a, e['action']]
                       for e in parse_lsda(im.blob, secs, frame)]
            require(frame['lsda'] == 0x17bfdc and len(table) == 36 and not list(obj.operands(key))
                    and read(im, frame['lsda'], 36) == table and regions == [[0,436,None,0],
                    [436,473,475,0],[478,488,496,1],[488,502,None,0]], 'wallet unwind')
            unwind = dict(address=frame['lsda'], table=table.hex(), regions=regions)
        else:
            require(not frame['lsda'], 'unexpected cleanup')
        rows.append(dict(start=a, end=end, method=method, dependency=dep, symbol=name,
                         target_body_sha256=digest(linked), source_body_sha256=digest(body),
                         source_offset=len(raw), comparison=metrics, relocations=masks, bindings=bindings,
                         controls=controls, unwind=unwind))
        raw.extend(body)
    print('Five Signature field tables, 36 unwind bytes, 15 changes and 14 redirects checked.')
    print(summarize([row['comparison'] for row in rows]))
    for gap in gaps:
        print(f"Excluded {gap['start']:#x}: {len(gap['source_hex'])//2} versus {gap['target_size']}")
    return dict(target_sha256=SHA256, records=rows, debug=fmt, excluded=gaps), raw


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory',type=Path)
    parser.add_argument('--save',action='store_true')
    args = parser.parse_args()
    doc,code = verify(load_image(),args.directory)
    for filename,content in [('records.json',json.dumps(doc,indent=2)+'\n'),('rebuilt.hex',code.hex()+'\n')]:
        path = HERE/filename
        if args.save:
            path.write_text(content)
        else:
            require(path.read_text() == content,f'changed {filename}')
