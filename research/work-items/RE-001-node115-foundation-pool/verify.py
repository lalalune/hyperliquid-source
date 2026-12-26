"""Check the local Rayon pool constructor, its bounds and its panic paths on #115."""

EXPECTED_VALIDATION_EXACT = ['rustc 1.95.0 (59807616e 2026-04-14)', 'binary: rustc', 'commit-hash: 59807616e1fa2540724bfbac14d7976d7e4a3860', 'commit-date: 2026-04-14', 'host: x86_64-unknown-linux-gnu', 'release: 1.95.0', 'LLVM version: 22.1.2', 'Offline build a', 'test worker_pool::tests::halves_before_clamping_and_accepts_reversed_bounds ... ok', 'test worker_pool::tests::nonzero_floor_applies_even_to_an_upper_bound_of_zero ... ok', 'test worker_pool::tests::reports_the_build_error - should panic ... ok', 'test local_pool ... ok', 'test result: ok. 4 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', '0x1563a60 build_worker_pool 277/337 raw', '0x1569f30 I/O error drop 189/209 raw', '0x156a9c0 pool error drop 11/15 raw', '0x156f5c0 ThreadPoolBuildError Debug 153/177 raw', '0x15006e0 pool error kind Debug 338/376 raw', '0x15eb450 I/O error Debug 5/9 raw', '0x1568980 argument cache shim 66/78 raw', '0x155fd80 argument cache callback 66/78 raw', 'Rejected 9 site changes, 8 opcodes and 45 redirects.', '3 new, 5 rechecked, 1279 bytes total.', 'Offline build b', 'test worker_pool::tests::halves_before_clamping_and_accepts_reversed_bounds ... ok', 'test worker_pool::tests::nonzero_floor_applies_even_to_an_upper_bound_of_zero ... ok', 'test worker_pool::tests::reports_the_build_error - should panic ... ok', 'test local_pool ... ok', 'test result: ok. 4 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', '0x1563a60 build_worker_pool 277/337 raw', '0x1569f30 I/O error drop 189/209 raw', '0x156a9c0 pool error drop 11/15 raw', '0x156f5c0 ThreadPoolBuildError Debug 153/177 raw', '0x15006e0 pool error kind Debug 338/376 raw', '0x15eb450 I/O error Debug 5/9 raw', '0x1568980 argument cache shim 66/78 raw', '0x155fd80 argument cache callback 66/78 raw', 'Rejected 9 site changes, 8 opcodes and 45 redirects.', '3 new, 5 rechecked, 1279 bytes total.']

def validation_exact_mismatch(value):
    return None if list(value) == EXPECTED_VALIDATION_EXACT else 'validation.txt'

def _exact_packet_check():
    _packet = __import__('pathlib').Path(__file__).resolve().parent
    if validation_exact_mismatch((_packet / 'validation.txt').read_text().splitlines()):
        raise SystemExit('validation.txt exact mismatch')

_exact_packet_check()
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
    0x1563a60: ('4pool9make_pool', 'build_worker_pool', None),
    0x1569f30: ('42drop_in_place$LT$std..io..error..Error', 'I/O error drop', 'rust-core'),
    0x156a9c0: ('53drop_in_place$LT$rayon_core..ThreadPoolBuildError', 'pool error drop', 'rust-core'),
    0x156f5c0: ('rayon_core..ThreadPoolBuildError$u20$as', 'ThreadPoolBuildError Debug', 'vendored-crates'),
    0x15006e0: ('fmt..Debug$GT$3fmt17h023903501cf51fef', 'pool error kind Debug', 'rust-core'),
    0x15eb450: ('fmt..Debug$GT$3fmt17hd2c653f4dc068dbd', 'I/O error Debug', 'rust-core'),
    0x1568980: ('vtable.shim', 'argument cache shim', 'rust-core'),
    0x155fd80: ('Once15call_once_force', 'argument cache callback', 'rust-std'),
}
GOT = {
    0x64e08f0: ('21available_parallelism', 0x5c9d330),
    0x64df9f0: ('4Once4call', 0x5c87d50),
    0x64df6a0: ('result13unwrap_failed', 0x1680c30),
    0x64df4c0: ('16panic_in_cleanup', 0x1680cab),
    0x64dfad0: ('DebugStruct5field', 0x167d950),
    0x64df4a0: ('_rjem_sdallocx', 0x635de30),
    0x64df830: ('option13unwrap_failed', 0x1680c10),
    0x64dffd0: ('lazy_lock14panic_poisoned', 0x5c9d1a0),
    0x64e1878: ('14repr_bitpacked4Repr', 0x5ca7ea0),
}
TABLES = {
    0x63fe250: (8, [(24, 0x1568980), (32, 0x155fd80)]),
    0x63fe8c0: (16, [(0, 0x156a9c0), (24, 0x156f5c0)]),
    0x63febe8: (8, [(24, 0x15006e0)]),
    0x64078f8: (24, [(24, 0x1686bd0), (32, 0x1686b70), (40, 0x168aa10)]),
}
SITES = {
    0x564969d: '488d1570112efbbf03000000be10000000b917000000ff15577be900',
    0x1563a8e: '48d1ea4939de4989df4d0f47fe490f42de4c39fa4c0f42fa4839da4c0f42fb',
    0x1563ab7: '4983ff014983d700',
    0x1563b00: 'e8ebeafaff',
    0x1563b78: '4c8d0519a9e904',
    0x1512616: 'e845a5feff4989c4483dffff000041bf',
    0x1513375: '488d155ca8fa04be23000000ff15a9c3',
    0x14fcb60: '488b47104885c07401c3',
    0x14fce34: 'ff15b63afe04',
}


def context(im):
    for site, raw in SITES.items():
        require(read(im, site, len(raw)//2) == bytes.fromhex(raw), f'site {site:#x}')
    require(read(im, 0x92a814, 23) == b'SlowAbciThreadPool::new'
            and im.relative()[0x64e1210] == 0x1563a60, 'caller')
    require(read(im, 0x465841, 34) == b'RAYON_NUM_THREADSRAYON_RS_NUM_CPUS', 'environment')
    require(im.location(0x64bdbd8, im.relative()) ==
            ('/home/ubuntu/hl/code_Mainnet/z_vendor/rayon-core/src/registry.rs', 704, 13),
            'registry location')
    require(read(im, 0x940502, 35) == b'assertion failed: t.get().is_null()', 'worker check')
    return {hex(site): raw for site, raw in SITES.items()}


def sources(directory):
    functions, symbols = [], {}
    for path in sorted(directory.glob('driver.*.rcgu.o')):
        b = Build(path.read_bytes())
        for (name, sec, val), (_, info, _, _, _, size) in zip(
                b.symbols, struct.iter_unpack('<IBBHQQ', b.data['.symtab']), strict=True):
            if sec and name:
                symbols[name] = b, sec, val
                if path.name.startswith('driver.pool.') and info & 15 == 2 and sec.startswith('.text.') and val == 0 and size == len(b.data[sec]):
                    functions.append((name, b, sec))
    return functions, symbols


def bindings(im, a, b, sec, target, symbols, chosen):
    result = []
    for p, k, d, (name, s, v) in b.operands(sec):
        dest = a+p+4+struct.unpack_from('<i', target, p)[0]
        item = dict(offset=p, destination=dest, symbol=name)
        require(d == -4 or (k == 2 and d == 20 and dest == 0x64f01d8), 'addend')
        if k == 9:
            marker, resolved = GOT[dest]
            require(marker in name and im.relative()[dest] == resolved, f'GOT {dest:#x}')
            item['resolved'] = resolved
        elif k == 4 and name == '_Unwind_Resume':
            require(liner['bucket']['plt_import'](im, dest) == name, 'unwind')
        elif k == 4 and dest == 0x15125f0:
            require('rayon_core8registry8Registry3new' in name, 'registry')
        elif k == 4:
            require(name.removeprefix('.text.') == chosen[dest][0], 'direct call')
        elif k == 2:
            owner = b
            if not s:
                owner, s, v = symbols[name]
            data = owner.data[s]
            if dest in (0x64f01c0, 0x64f01d8):
                require('build_mode9ARGUMENTS' in name and dest-d-4 == 0x64f01c0
                        and data == read(im, 0x64f01c0, 32) == struct.pack('<4Q', 0, 0, 0, 3),
                        'argument cache')
                (off, kind, add, (init, _, _)), = owner.operands(s)
                require((off, kind, add) == (0, 1, 0) and 'FnOnce9call_once' in init
                        and im.relative()[0x64f01c0] == 0x1568de0, 'initializer')
                item['initializer'] = init
            elif dest in TABLES:
                size, entries = TABLES[dest]
                require(v == 0 and data == read(im, dest, entries[-1][0]+8)
                        and struct.unpack_from('<QQQ', data) == (0, size, 8), 'vtable layout')
                methods = []
                for (off, kind, add, (label, _, _)), (pos, address) in zip(
                        owner.operands(s), entries, strict=True):
                    require((off, kind, add) == (pos, 1, 0)
                            and im.relative()[dest+pos] == address, 'vtable address')
                    if address in chosen:
                        require(label.removeprefix('.text.') == chosen[address][0], 'vtable method')
                    else:
                        require(('9write_str', '10write_char', '9write_fmt')[(pos-24)//8] in label,
                                'padding method')
                    methods.append(dict(offset=off, symbol=label, destination=address))
                item['methods'] = methods
            elif dest == 0x63fe498:
                require(im.location(dest, im.relative()) == ('base/src/u.rs', 574, 68), 'pool unwrap')
                _, length, line, col = struct.unpack('<QQII', data)
                (off, kind, add, (_, path, ptr)), = owner.operands(s)
                source = Path(owner.data[path][ptr+add:ptr+add+length].decode())
                require((off, kind) == (0, 1) and source.resolve() ==
                        HERE.parents[2] / 'src/node115-base/src/worker_pool.rs'
                        and source.read_text().splitlines()[line-1][col-1:].startswith('unwrap()'),
                        'builder failure')
                item['source'] = [source.name, line, col]
            elif dest == 0x459f20:
                require(data[v:v+4] == read(im, dest, 4) == b'kind', 'field')
            else:
                require(v == 0, 'data base')
                item.update(base['check_data'](im, dest, owner, s))
        else:
            raise ValueError('unhandled operand')
        result.append(item)
    return result


def verify(im, directory):
    observed = context(im)
    functions, symbols = sources(directory)
    chosen, rows, code = {}, {}, bytearray()
    for a, (marker, method, dep) in ROOTS.items():
        end = im.exact_fde(a)[1]
        chosen[a], = [(n, b, s) for n, b, s in functions if marker in n and len(b.data[s]) == end-a]
        name, b, sec = chosen[a]
        target = read(im, a, end-a)
        body = b.data[sec]
        fields = [dict(offset=p, kind=k, addend=d) for p, k, d, _ in b.operands(sec)]
        metrics = compare(body, target, fields)
        require(metrics['relocation_qualified'], f'body {a:#x}')
        rows[a] = dict(start=a, end=end, method=method, dependency=dep, symbol=name,
                       target_body_sha256=digest(target), source_body_sha256=digest(body),
                       source_offset=len(code), comparison=metrics, relocations=fields)
        code.extend(body)
        print(f'{a:#x} {method} {metrics["raw_equal_bytes"]}/{end-a} raw')
    for a, (_, b, sec) in chosen.items():
        rows[a]['bindings'] = bindings(im, a, b, sec, read(im, a, rows[a]['end']-a), symbols, chosen)
    negative = []
    for marker, addr in [('Registry3new17h', 0x15125f0), ('15get_num_threads', 0x14fcb60)]:
        size, = [len(b.data[s]) for n, b, s in functions if marker in n]
        length = im.exact_fde(addr)[1]-addr
        require(size != length, 'revisit unmatched registry')
        negative.append(dict(address=addr, source_bytes=size, target_bytes=length))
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
    return dict(target_sha256=SHA256, records=records, rechecked=rechecked, context=observed, unmatched=negative), code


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
