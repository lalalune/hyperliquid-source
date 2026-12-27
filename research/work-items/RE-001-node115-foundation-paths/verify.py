"""Verify the #115 numeric path filter, sorting, collection and formatting."""
import argparse
import json
from pathlib import Path
import runpy
import struct

HERE = Path(__file__).resolve().parent
base = runpy.run_path(str(HERE.parent / 'RE-001-node115-foundation-blocking/verify.py'))
from bole_rate115 import SHA256, load_image
from byte_progress import compare, digest, require

Build, liner, read = base['Build'], base['liner'], base['read']

ROOTS = {
    0x15623e0: (6, '5paths13numeric_paths', 'numeric paths', None),
    0x1568570: (6, 'FnMut', 'numeric path filter call_mut', 'rust-core'),
    0x1532810: (6, 'SpecFromIterNested', 'collect path numbers', 'rust-alloc'),
    0x15331c0: (5, 'SpecFromIterNested', 'collect canonical paths', 'rust-alloc'),
    0x1532490: (5, 'IntoIter$LT$T$C$A$GT$', 'format numeric paths fold', 'rust-alloc'),
    0x153c970: (5, 'dying_next', 'path set consuming traversal', 'rust-alloc'),
    0x1539340: (5, '65drop_in_place', 'path vector cleanup', 'rust-core'),
    0x1537d60: (6, '193drop_in_place', 'filtered paths cleanup', 'rust-core'),
    0x1542140: (6, 'BTreeMap', 'owned path set drop', 'rust-alloc'),
    0x1531e10: (5, '6StringNt', 'path prefix Display', 'rust-alloc'),
    0x15ebba0: (6, 'Display', 'path suffix Display', 'rust-core'),
    0x14cac50: (6, 'do_reserve_and_handle', 'numeric vector reserve', 'rust-alloc'),
    0x14cab60: (6, 'finish_grow', 'numeric vector grow', 'rust-alloc'),
    0x15504d0: (6, 'ipnsort', 'numeric path sort', 'rust-core'),
    0x15506d0: (6, 'quicksort', 'numeric path quicksort', 'rust-core'),
    0x1550340: (6, 'median3_rec', 'numeric path pivot', 'rust-core'),
    0x1550630: (6, 'heapsort', 'numeric path heapsort', 'rust-core'),
    0x14c6420: (6, 'small_sort_network', 'numeric path small sort', 'rust-core'),
}
GOT = {
    0x64df6e8: ('12format_inner', 0x141e3a0),
    0x64df4a0: ('_rjem_sdallocx', 0x635de30),
    0x64df730: ('panicking5panic', 0x1680e60),
    0x64e10b0: ('ipnsort', 0x15504d0),
    0x64df4c0: ('16panic_in_cleanup', 0x1680cab),
    0x64df480: ('_rjem_malloc', 0x6355830),
    0x64df498: ('12handle_error', 0x141e264),
    0x64df580: ('_rjem_rallocx', 0x635a790),
    0x64df588: ('_rjem_realloc', 0x635a7a0),
    0x64df590: ('_rjem_mallocx', 0x63577f0),
    0x64e0a98: ('3num3impyNtB9_7Display3fmt', 0x1689420),
    0x64df720: ('Formatter3pad', 0x167fa70),
    0x64df830: ('option13unwrap_failed', 0x1680c10),
    0x64e10b8: ('heapsort', 0x1550630),
    0x64dfb58: ('panic_on_ord_violation', 0x1686060),
}
SITES = {
    0x595a8ae: '4c89fa4c89e14531c0ff154b69b800',
    0x5a6a045: '41b9050000004889ef488d7424704c89fa4889d94c8d05330eedfaff15a271a700',
    0x93ae93: '2e6a736f6e',
    0x1532891: '48894c24504c89e74c89fee8cf5c0300',
    0x1532990: '48894c24204889ef4c89e6e8d05b0300',
    0x153324e: '488d7424204889dfe835f2ffff',
    0x156864c: '4883fd11734241bd0100',
    0x15686b6: '48f7e67025420fb6143983c2d04801d0400f92c783fa09',
    0x15324e0: '488b034889442418',
    0x15625c4: '4c8b41f8488b314c39c673e34889d74d',
    0x1562545: '488d7424684889dfe86e0cfdff',
    0x440ec7: 'c0c0c000',
}


def context(im):
    for site, raw in SITES.items():
        require(read(im, site, len(raw)//2) == bytes.fromhex(raw), f'site {site:#x}')
    require(im.relative()[0x64e1208] == 0x15623e0, 'listing consumers')
    return {hex(site): raw for site, raw in SITES.items()}


def symbol(name):
    return name.removeprefix('.text.').split('.llvm.')[0]


def sources(directory):
    functions, symbols = [], {}
    for path in sorted(directory.glob('driver.*.rcgu.o')):
        b = Build(path.read_bytes())
        for (name, sec, val), (_, info, _, _, _, size) in zip(
                b.symbols, struct.iter_unpack('<IBBHQQ', b.data['.symtab']), strict=True):
            if sec and name:
                symbols[name] = b, sec, val
                if path.name.startswith('driver.paths.') and info & 15 == 2 and sec.startswith('.text.') and val == 0 and size == len(b.data[sec]):
                    functions.append((name, b, sec))
    return functions, symbols


def bindings(im, a, b, sec, target, symbols, chosen, imports):
    result = []
    for p, k, d, (name, s, v) in b.operands(sec):
        dest = a+p+4+struct.unpack_from('<i', target, p)[0]
        item = dict(offset=p, destination=dest, symbol=name)

        require(d == -4, 'addend')
        if k == 9 and dest in (0x64df9f8, 0x64df508):
            require(imports[dest] == name == {0x64df9f8: 'bcmp', 0x64df508: 'memcpy'}[dest], 'import')
        elif k == 9:
            marker, resolved = GOT[dest]
            require(marker in name and im.relative()[dest] == resolved, f'GOT {dest:#x}')
            item['resolved'] = resolved
            if resolved in chosen:
                require(symbol(name) == symbol(chosen[resolved][0]), 'GOT method')
        elif k == 4 and name == '_Unwind_Resume':
            require(liner['bucket']['plt_import'](im, dest) == name, 'unwind')
        elif k in (2, 4) and dest in chosen:
            require(symbol(name) == symbol(chosen[dest][0]), f'callee {dest:#x}')
        elif k == 2:
            owner = b
            if not s:
                owner, s, v = symbols[name]
            data = owner.data[s]
            if dest == 0x63fe468:
                require(im.location(dest, im.relative()) == ('base/src/u.rs', 431, 9), 'slash assertion')
                _, length, line, col = struct.unpack('<QQII', data)
                (off, kind, add, (_, path, ptr)), = owner.operands(s)
                source = Path(owner.data[path][ptr+add:ptr+add+length].decode())
                require((off, kind) == (0, 1) and source.resolve() ==
                        HERE.parents[2] / 'src/node115-base/src/numeric_paths.rs'
                        and source.read_text().splitlines()[line-1][col-1:].startswith('assert!'),
                        'assertion source')
                item['source'] = [source.name, line, col]
            elif dest in (0x449b0f, 0x440ec7, 0x467750):
                literal = {0x449b0f: bytes.fromhex('c0012f00'), 0x440ec7: bytes.fromhex('c0c0c000'),
                           0x467750: b"assertion failed: !base_dir.ends_with('/')"}[dest]
                require(data[v:v+len(literal)] == literal == read(im, dest, len(literal)), 'literal')
                item['literal'] = literal.hex()
            else:
                require(v == 0 and dest in (0x63fd858, 0x63fd888), 'data base')
                item.update(base['check_data'](im, dest, owner, s))
        else:
            raise ValueError('unhandled operand')
        result.append(item)
    return result


EXPECTED_VALIDATION_TXT_EXACT = ['rustc 1.95.0 (59807616e 2026-04-14)', 'binary: rustc', 'commit-hash: 59807616e1fa2540724bfbac14d7976d7e4a3860', 'commit-date: 2026-04-14', 'host: x86_64-unknown-linux-gnu', 'release: 1.95.0', 'LLVM version: 22.1.2', 'Offline build a', '0x15623e0 numeric paths 578/641 raw', '0x1568570 numeric path filter call_mut 393/405 raw', '0x1532810 collect path numbers 799/859 raw', '0x15331c0 collect canonical paths 232/262 raw', '0x1532490 format numeric paths fold 288/319 raw', '0x153c970 path set consuming traversal 906/938 raw', '0x1539340 path vector cleanup 116/124 raw', '0x1537d60 filtered paths cleanup 125/133 raw', '0x1542140 owned path set drop 184/196 raw', '0x1531e10 path prefix Display 16/20 raw', '0x15ebba0 path suffix Display 15/19 raw', '0x14cac50 numeric vector reserve 130/142 raw', '0x14cab60 numeric vector grow 217/233 raw', '0x15504d0 numeric path sort 345/347 raw', '0x15506d0 numeric path quicksort 780/796 raw', '0x1550340 numeric path pivot 167/167 raw', '0x1550630 numeric path heapsort 151/151 raw', '0x14c6420 numeric path small sort 1805/1813 raw', 'Rejected 12 site changes, 18 opcodes and 86 redirects.', '6 new, 12 rechecked, 7565 bytes total.', 'Offline build b', '0x15623e0 numeric paths 578/641 raw', '0x1568570 numeric path filter call_mut 393/405 raw', '0x1532810 collect path numbers 799/859 raw', '0x15331c0 collect canonical paths 232/262 raw', '0x1532490 format numeric paths fold 288/319 raw', '0x153c970 path set consuming traversal 906/938 raw', '0x1539340 path vector cleanup 116/124 raw', '0x1537d60 filtered paths cleanup 125/133 raw', '0x1542140 owned path set drop 184/196 raw', '0x1531e10 path prefix Display 16/20 raw', '0x15ebba0 path suffix Display 15/19 raw', '0x14cac50 numeric vector reserve 130/142 raw', '0x14cab60 numeric vector grow 217/233 raw', '0x15504d0 numeric path sort 345/347 raw', '0x15506d0 numeric path quicksort 780/796 raw', '0x1550340 numeric path pivot 167/167 raw', '0x1550630 numeric path heapsort 151/151 raw', '0x14c6420 numeric path small sort 1805/1813 raw', 'Rejected 12 site changes, 18 opcodes and 86 redirects.', '6 new, 12 rechecked, 7565 bytes total.', '     Running tests/numeric_paths.rs (work/foundation-wave20-integrated/test-liner/debug/deps/numeric_paths-516ae8489b47c357)', '', 'running 3 tests', 'test strips_both_ends_and_preserves_repeated_numeric_values ... ok', 'test trailing_slash_fails_even_for_an_empty_listing - should panic ... ok', 'test empty_base_still_requires_slash_and_large_lists_sort_numerically ... ok', '', 'test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s']

def validation_txt_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_VALIDATION_TXT_EXACT else 'validation.txt'


def verify(im, directory):
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if validation_txt_exact_mismatch(open(_exact_dir / 'validation.txt').read().splitlines()):
        raise AssertionError('validation.txt exact mismatch')
    observed = context(im)
    builds = {units: sources(directory / str(units)) for units in (5, 6)}
    imports = liner['imports'](im)
    chosen, rows, code = {}, {}, bytearray()
    for a, (units, marker, method, dep) in ROOTS.items():
        functions, _ = builds[units]
        end = im.exact_fde(a)[1]
        chosen[a], = [(n, b, s) for n, b, s in functions if marker in n and len(b.data[s]) == end-a]
        name, b, sec = chosen[a]
        target = read(im, a, end-a)
        body = b.data[sec]
        fields = [dict(offset=p, kind=k, addend=d) for p, k, d, _ in b.operands(sec)]
        metrics = compare(body, target, fields)
        require(metrics['relocation_qualified'], f'body {a:#x}')
        rows[a] = dict(start=a, end=end, units=units, method=method, dependency=dep, symbol=name,
                       target_body_sha256=digest(target), source_body_sha256=digest(body),
                       source_offset=len(code), comparison=metrics, relocations=fields)
        code.extend(body)
        print(f'{a:#x} {method} {metrics["raw_equal_bytes"]}/{end-a} raw')
    for a, (_, b, sec) in chosen.items():
        rows[a]['bindings'] = bindings(im, a, b, sec, read(im, a, rows[a]['end']-a), builds[rows[a]["units"]][1], chosen, imports)
    controls(im, list(rows.values()), code)
    registry = json.loads((HERE.parents[1] / "byte-windows.json").read_bytes())
    old = {w["start"]: w for w in registry["windows"] if w["target"] == "node115"
           and w["evidence"] != str((HERE / "records.json").relative_to(HERE.parents[2]))}
    records, rechecked = [], []
    for addr, row in sorted(rows.items()):
        if addr in old:
            require(old[addr]["end"] == row["end"] and old[addr]["target_body_sha256"]
                    == row["target_body_sha256"], "existing interval")
            rechecked.append(dict(row, prior_id=old[addr]["id"]))
        else:
            records.append(row)
    print(f"{len(records)} new, {len(rechecked)} rechecked, {len(code)} bytes total.")
    return dict(target_sha256=SHA256, records=records, rechecked=rechecked, context=observed), code


def check_code(row, code, target):
    result = compare(code, target, row['relocations'])
    require(result['relocation_qualified'], 'opcode')
    for field, link in zip(row['relocations'], row['bindings'], strict=True):
        pos = field['offset']
        disp, = struct.unpack_from('<i', target, pos)
        dest = disp if field['kind'] == 22 else row['start'] + pos + 4 + disp
        require(dest == link['destination'], 'redirect')


def controls(im, records, source):
    im.blob = bytearray(im.blob)
    for address in SITES:
        p = im.offset(address)
        im.blob[p] ^= 1
        try:
            context(im)
        except ValueError as exc:
            require(str(exc) == f'site {address:#x}', 'wrong context failure')
        else:
            raise ValueError('accepted context change')
        finally:
            im.blob[p] ^= 1
    count = 0
    for row in records:
        a = row['start']
        code = source[row['source_offset']:][:row['end']-a]
        target = bytearray(read(im, a, len(code)))
        check_code(row, code, target)
        target[0] ^= 1
        require(not compare(code, target, row['relocations'])['relocation_qualified'], 'opcode')
        target[0] ^= 1
        for field in row['relocations']:
            pos = field['offset']
            target[pos] ^= 1
            require(compare(code, target, row['relocations'])['relocation_qualified'], 'displacement mask')
            try:
                check_code(row, code, target)
            except ValueError as exc:
                require(str(exc) == 'redirect', 'unexpected failure')
            else:
                raise ValueError('accepted redirect')
            target[pos] ^= 1
            count += 1
    print(f"Rejected {len(SITES)} site changes, {len(records)} opcodes and {count} redirects.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--save", action="store_true")
    args = parser.parse_args()
    doc, code = verify(load_image(), args.directory)
    for filename, content in [("records.json", json.dumps(doc, indent=2) + "\n"),
                              ("rebuilt.hex", code.hex() + "\n")]:
        path = HERE / filename
        if args.save:
            path.write_text(content)
        else:
            require(path.read_text() == content, f"changed {filename}")
