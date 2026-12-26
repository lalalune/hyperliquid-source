"""Check the #115 conditional dispatch windows and linked Tokio runtime paths."""
import argparse
import json
from pathlib import Path
import runpy
import struct


EXPECTED_VALIDATION_EXACT = ['rustc 1.95.0 (59807616e 2026-04-14)', 'binary: rustc', 'commit-hash: 59807616e1fa2540724bfbac14d7976d7e4a3860', 'commit-date: 2026-04-14', 'host: x86_64-unknown-linux-gnu', 'release: 1.95.0', 'LLVM version: 22.1.2', 'test direct_mode_skips_the_adapter_and_moves_the_result ... ok', 'test every_nonzero_mode_uses_the_adapter_once ... ok', 'Offline build first', 'test tests::outside_the_runtime ... ok', 'test tests::current_thread_rejects_before_running_work ... ok', 'test tests::worker_reentry_and_unwind ... ok', 'test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'Checked 7 context changes, 55 opcodes, 996 redirects and TLS rewrites.', '20 dispatch windows, 10738 bytes', '43 new, 12 rechecked, 20406 bytes total.', 'Offline build second', 'test tests::outside_the_runtime ... ok', 'test tests::current_thread_rejects_before_running_work ... ok', 'test tests::worker_reentry_and_unwind ... ok', 'test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'Checked 7 context changes, 55 opcodes, 996 redirects and TLS rewrites.', '20 dispatch windows, 10738 bytes', '43 new, 12 rechecked, 20406 bytes total.']

def validation_exact_mismatch(value):
    return None if list(value) == EXPECTED_VALIDATION_EXACT else 'validation.txt'

def _exact_packet_check():
    _packet = __import__('pathlib').Path(__file__).resolve().parent
    if validation_exact_mismatch((_packet / 'validation.txt').read_text().splitlines()):
        raise SystemExit('validation.txt exact mismatch')
_exact_packet_check()

HERE = Path(__file__).resolve().parent
lock = runpy.run_path(str(HERE.parent / 'RE-001-node115-foundation-lock-order/verify.py'))
from bole_rate115 import SHA256, load_image
from byte_progress import compare, digest, require

liner, read, Build = lock['liner'], lock['read'], lock['Build']
# Dispatch -> (scheduler setup, opaque work on both paths). Names model ABI only.
DISPATCH = {
    0x4e452c0: (0x5a9e680, 0x58230c0),
    0x4e454e0: (0x5aa3520, 0x58235d0),
    0x4e45c50: (0x5aa50e0, 0x5823480),
    0x4e45e70: (0x5a9eb20, 0x5823210),
    0x4e47f90: (0x5a9d400, 0x5822f70),
    0x4e481b0: (0x5aa1e00, 0x58241f0),
    0x4e48cc0: (0x5aa5a20, 0x5823750),
    0x4e49b80: (0x5a9fda0, 0x5823bc0),
    0x4e49da0: (0x5aa6800, 0x58239f0),
    0x4e49fc0: (0x5a9cf60, 0x58238a0),
    0x26a21b0: (0x2452fc0, 0x269a1b0),
    0x26a23d0: (0x24521c0, 0x269ab70),
    0x26a25f0: (0x24525c0, 0x269ae20),
    0x4e45a30: (0x5aa1020, 0x4e363c0),
    0x4e46090: (0x5a9f900, 0x4e34ce0),
    0x4e46e40: (0x5aa5580, 0x4e35c10),
    0x4e47350: (0x5a9d8a0, 0x4e34320),
    0x4e49960: (0x5aa39c0, 0x4e35e90),
    0x4e4a740: (0x5aa4300, 0x4e35990),
    0x4e48ee0: (0x5aa06e0, 0x4e36140),
}
# Check the callsite too for each extra scheduler reached from a larger FDE.
SETUP = {
    0x26a21b0: 0x2452fc0,
    0x26a23d0: 0x24521c0,
    0x26a25f0: 0x24525c0,
    0x269ae20: 0x2451bc0,
    0x269ab70: 0x24527c0,
    0x2700cc0: 0x24531c0,
    0x2701050: 0x2451dc0,
    0x27013e0: 0x24533c0,
    0x2701770: 0x24523c0,
    0x2700010: 0x2451fc0,
    0x26ff210: 0x24529c0,
    0x27005e0: 0x24519c0,
    0x26ff830: 0x2452dc0,
    0x26fe940: 0x2452bc0,
}
SHAPES = {
    534: ('blocking5small', 'blocking7compute', 'indirect reference'),
    538: ('blocking7perform', 'blocking7execute', 'aggregate'),
    556: ('borrowed4pair', 'borrowed5apply', 'reference and slice'),
}
TOKIO = 'vendored-crates'
ROOTS = {
    **{a: ('with_scheduler17h', 'Tokio with_scheduler before blocking', TOKIO)
       for a in SETUP.values()},
    0x5cfa9d0: ('Scoped$LT$T$GT$4with', 'Tokio Scoped::with on reset', TOKIO),
    0x5ce9880: ('block_in_place..Reset', 'Tokio worker reset', TOKIO),
    0x5cfeb40: ('exit_runtime..Reset', 'Tokio runtime reset', TOKIO),
    0x5cdeaf0: ('WorkerMetrics13set_thread_id', 'Tokio worker thread ID', TOKIO),
    **{a: ('21push_back_or_overflow', 'Tokio local queue push', TOKIO)
       for a in (0x2e2fa40, 0x581c880)},
    0x5cfc6f0: ('FnOnce9call_once', 'Tokio context accessor', 'rust-core'),
    0x5cefff0: ('Debug$GT$3fmt17hd4e4614caf3f5681E', 'metrics poison error Debug', 'rust-std'),
    0x5ce42f0: ('16push_remote_task', 'Tokio remote task push', TOKIO),
    0x5cdd190: ('156drop_in_place$LT$std..sync..poison', 'metrics poison guard', 'rust-core'),
    **{a: ('fmt..Display$GT$3fmt', 'panic message Display', 'rust-core')
       for a in (0x5616320, 0x24a7c50)},
    0x5c9d1c0: ('18panic_access_error', 'panic_access_error', 'rust-std'),
    0x5ca9930: ('11AccessError', 'AccessError::fmt', 'rust-std'),
    0x5c9d1f0: ('12init_current', 'init_current', 'rust-std'),
    0x5ca4480: ('ThreadId3new9exhausted', 'thread ID exhaustion', 'rust-std'),
    **{a: ('native5eager7destroy', 'runtime TLS destructor', 'rust-std')
       for a in (0x5cdf410, 0x26a05f0, 0x4e39140)},
    **{a: ('20abort_on_dtor_unwind', 'abort_on_dtor_unwind', 'rust-std')
       for a in (0x5cdf270, 0x262d960)},
}
GOT = {
    0x64e09a8: ('18panic_access_error', 0x5c9d1c0),
    0x64e0510: ('10linux_like8register', 0x5ca0d20),
    0x64df6b8: ('panic_fmt', 0x1680e80),
    0x64e61d8: ('exit_runtime..Reset', 0x5cfeb40),
    0x64e61e0: ('block_in_place..Reset', 0x5ce9880),
    0x64df4c0: ('panic_in_cleanup', 0x1680cab),
    0x64e12e0: ('22panic_already_borrowed', 0x1680b70),
    0x64df730: ('panicking5panic', 0x1680e60),
    0x64e1770: ('WorkerMetrics13set_thread_id', 0x5cdeaf0),
    0x64dfe58: ('5alloc6SystemE9drop_slow', 0x5c98b40),
    0x64df620: ('18panic_bounds_check', 0x1680cbf),
    0x64dfe90: ('GLOBAL_PANIC_COUNT', 0x6500090),
    0x64e06a8: ('lock_contended', 0x5c843b0),
    0x64e06b0: ('is_zero_slow_path', 0x5c9f140),
    0x64df6a0: ('unwrap_failed', 0x1680c30),
    0x64df720: ('Formatter3pad', 0x167fa70),
    0x64dfdc8: ('9drop_slow', 0x5ce8da0),
    0x64dfdb8: ('9drop_slow', 0x5ce86d0),
    0x64e02e8: ('process5abort', 0x5c9b050),
    0x64df490: ('handle_alloc_error', 0x141e251),
    0x64e1838: ('AccessError', 0x5ca9930),
    0x64df520: ('panic_const_add_overflow', 0x1681da0),
    0x64e01f8: ('9lock_slow', 0x5bb59d0),
    0x64e0f38: ('11unlock_slow', 0x5bb5650),
    0x64e88a8: ('13push_overflow', 0x5ce3670),
}
# These callees remain open. Pin the operand, with no body credit.
OPEN = {
    0x243ae40: 'worker..Core',
    0x5cf8cb0: 'worker..Core',
    **{a: 'pool14spawn_blocking' for a in (0x2b3b6d0, 0x2b3e350, 0x2b3d540, 0x2b3b980,
        0x2b3c720, 0x2b3bee0, 0x2b3b130, 0x2b3ae80, 0x2b3c470, 0x2b3cfa0, 0x2b3e600,
        0x2b3d7f0, 0x2b3bc30, 0x2b3e0a0)},
    0x5ca0e20: 'guard3key6enable',
    0x5cad560: '9write_fmt',
    0x5c731f0: '13drop_in_place',
    0x5cee210: '9write_fmt',
    0x5cdfa40: 'drop_in_place',
    0x22f30d0: '9write_fmt',
    0x26b57c0: 'drop_in_place',
    0x4e18360: 'abort_on_dtor_unwind',
    0x5ce0ab0: 'runtime..task..Task',
}
SITES = {
    0x2bb37fa: 'ba01000000e8ace9aeff',
    0x5486046: 'ba01000000e8e0f99bff',
    0x5861cde: '89eae8db355eff',
    0x58613de: '89eae89b875eff',
    0x5a9fe08: '41803f007461',
    0x5a9fe85: '740c83f8027403c60301',
    0x5a9fe93: '488d053abfe9faba41000000',
}


def context(im):
    for site, raw in SITES.items():
        require(read(im, site, len(raw)//2) == bytes.fromhex(raw), f'site {site:#x}')
    phoff, = struct.unpack_from('<Q', im.blob, 32)
    stride, count = struct.unpack_from('<HH', im.blob, 54)
    segments = [struct.unpack_from('<II6Q', im.blob, phoff + i * stride) for i in range(count)]
    tls, = [seg for seg in segments if seg[0] == 7]
    require((tls[3], tls[6], tls[7]) == (im.named['.tdata']['address'], 0x1180, 16), 'TLS')
    require(read(im, 0x93bdd4, 65) ==
            b'can call blocking only when running on the multi-threaded runtime', 'runtime error')
    refs = {}
    for caller, dest in SETUP.items():
        code = read(im, caller, im.exact_fde(caller)[1]-caller)
        site, = [caller+i for i in range(len(code)-4) if code[i] == 0xe8
                 and caller+i+5+struct.unpack_from('<i', code, i+1)[0] == dest]
        require(im.location(0x64375a8, im.relative()) == ('base/src/u.rs', 531, 9), 'setup caller')
        require(any(code[i:i+3] == b'\x48\x8d\x15' and caller+i+7+
                    struct.unpack_from('<i', code, i+3)[0] == 0x64375a8
                    for i in range(max(0, site-caller-24), site-caller)), 'setup source location')
        refs[hex(site)] = dest
    return dict(sites={hex(k): v for k, v in SITES.items()}, setup_calls=refs)


def sources(directory):
    functions, symbols = [], {}
    for path in sorted(directory.glob('driver.*.rcgu.o')):
        if path.name.split('.')[1].split('-')[0] not in ('blocking', 'tokio', 'std', 'core', 'alloc'):
            continue
        b = Build(path.read_bytes())
        for (name, sec, val), (_, info, _, _, _, size) in zip(
                b.symbols, struct.iter_unpack('<IBBHQQ', b.data['.symtab']), strict=True):
            if not sec:
                continue
            if name:
                symbols[name] = b, sec, val, size
            if info & 15 == 2 and sec.startswith('.text.') and val == 0 and size == len(b.data[sec]):
                functions.append((name, b, sec))
    return sorted(functions, key=lambda x: x[0]), symbols


def check_data(im, dest, owner, sec):
    data = owner.data[sec]
    ops = list(owner.operands(sec))
    if not ops:
        require(sec.startswith('.rodata.') and data and data == read(im, dest, len(data)),
                f'literal {dest:#x}')
        return dict(literal=data.hex())
    if dest == 0x64c5560:
        require(data == struct.pack('<4Q', 0, 16, 8, 0) == read(im, dest, 32), 'guard vtable')
        require([(p, k, d) for p, k, d, _ in ops] == [(0, 1, 0), (24, 1, 0)], 'vtable fields')
        methods = [ref[0] for _, _, _, ref in ops]
        require('156drop_in_place' in methods[0] and ROOTS[0x5cefff0][0] in methods[1], 'guard methods')
        values = [im.relative()[dest + p] for p in (0, 24)]
        require(values == [0x5cdd190, 0x5cefff0], 'guard vtable addresses')
        return dict(methods=methods, resolved=values)
    loc = im.location(dest, im.relative())
    _, length, line, col = struct.unpack('<QQII', data)
    (offset, kind, add, (_, path, ptr)), = ops
    require((offset, kind) == (0, 1), 'file address')
    name = owner.data[path][ptr+add:ptr+add+length].decode()
    if loc == ('base/src/u.rs', 531, 9):
        require(Path(name).resolve() == HERE / 'lib.rs' and
                Path(name).read_text().splitlines()[line-1][col-1:].startswith('block_in_place(work)'),
                'runtime adapter site')
        suffix = 'lib.rs'
    else:
        suffix = loc[0].replace('/home/ubuntu/hl/code_Mainnet/z_vendor/tokio/', 'tokio-1.53.1/')
        require(name.endswith('/'+suffix) and (line, col) == loc[1:], f'location {dest:#x}')
    return dict(location=loc, source=[suffix, line, col])


def bindings(im, imports, symbols, a, build, sec, target):
    result, calls = [], []
    for pos, kind, add, (label, section, val) in build.operands(sec):
        require(add == -4, 'operand addend')
        disp, = struct.unpack_from('<i', target, pos)
        dest = disp if kind == 22 else a + pos + 4 + disp
        item = dict(offset=pos, destination=dest, symbol=label)
        if kind == 22:
            owner, tls, ptr, size = symbols[label]
            require(ptr == 0, 'TLS symbol')
            if disp == -0x1130:
                require('7context7CONTEXT' in label and size == 80 and tls.startswith('.tdata.'),
                        'Tokio TLS object')
                base = im.named['.tdata']['address'] + 0x50
                require(owner.data[tls] == read(im, base, size)
                        and not list(owner.operands(tls))
                        and all(x not in im.relative() for x in range(base, base+size)), 'TLS initializer')
            else:
                marker = {-0x428: '7current7CURRENT', -0x420: '7current2id2ID'}[disp]
                bss = im.named['.tbss']
                address = im.named['.tdata']['address'] + 0x1180 + disp
                require(tls.startswith('.tbss.') and marker in label and size == 8
                        and bss['address'] <= address <= bss['address']+bss['size']-size, 'std TLS')
        elif kind == 9:
            if label in ('malloc', 'syscall'):
                require(imports[dest] == label, 'dynamic symbol')
            else:
                marker, value = GOT[dest]
                require(marker in label and im.relative()[dest] == value, f'GOT {dest:#x}')
                item['resolved'] = value
        elif kind == 4 and label == '_Unwind_Resume':
            require(liner['bucket']['plt_import'](im, dest) == label, 'unwind')
        elif kind == 4 and a in DISPATCH and dest in DISPATCH[a]:
            setup, work = DISPATCH[a]
            if dest == setup:
                require('with_scheduler17h' in label, 'setup')
                size = im.exact_fde(setup)[1] - setup
                require(size == (510 if a in SETUP else 1169), 'setup size')
                if size == 1169:
                    require(read(im, setup+0x68, 6) == bytes.fromhex(SITES[0x5a9fe08])
                            and read(im, setup+0xe5, 10) == bytes.fromhex(SITES[0x5a9fe85]),
                            'long setup')
                item['setup_bytes'] = size
            else:
                require(SHAPES[len(target)][1] in label, 'work')
                item['opaque_work_bytes'] = im.exact_fde(work)[1] - work
            calls.append(dest)
        elif kind in (2, 4) and dest in ROOTS:
            require(ROOTS[dest][0] in label, f'linked routine {dest:#x}')
        elif kind == 4 and dest in OPEN:
            require(OPEN[dest] in label, f'open routine {dest:#x}')
        elif kind == 2 and dest == 0x6500050:
            bss = im.named['.bss']
            require('ThreadId3new7COUNTER' in label and
                    bss['address'] <= dest <= bss['address']+bss['size']-8, 'thread ID counter')
        elif kind == 2:
            owner = build
            if not section:
                owner, section, val, _ = symbols[label]
            if section.startswith('.rodata.str'):
                text = owner.data[section][val:].split(b'\x00', 1)[0] + b'\x00'
                require(text == read(im, dest, len(text)), 'merged literal')
                item['literal'] = text.hex()
                result.append(item)
                continue
            require(val == 0, f'data symbol {val} {section} {label} {dest:#x}')
            item.update(check_data(im, dest, owner, section))
        else:
            raise ValueError(f'unexpected {a:#x} {pos} {kind} {dest:#x} {label}')
        result.append(item)
    if a in DISPATCH:
        setup, work = DISPATCH[a]
        require(calls == [setup, work, work], 'two calls to the same work')
    return result


def verify(im, directory):
    observed = context(im)
    imports = liner['imports'](im)
    builds = {n: sources(directory / str(n)) for n in (64, 8)}
    rows, code = {}, bytearray()
    for a in sorted([*DISPATCH, *ROOTS]):
        end = im.exact_fde(a)[1]
        target = read(im, a, end-a)
        if a in DISPATCH:
            marker, _, shape = SHAPES[len(target)]
            method, dependency = 'run_maybe_blocking '+shape, None
        else:
            marker, method, dependency = ROOTS[a]
        units = 8 if a == 0x5cfeb40 else 64
        functions, symbols = builds[units]
        # Select by name and complete extent before comparison. Duplicated
        # instances can have distinct compiler hashes or local symbol names.
        hits = [(n, b, s) for n, b, s in functions
                if marker in n and len(b.data[s]) == len(target)]
        require(bool(hits), f'no source for {a:#x}')
        name, b, sec = hits[0]
        body = b.data[sec]
        fields = [dict(offset=p, kind=k, addend=d,
                       **({'relaxation': 'gottpoff-ie-le'} if k == 22 else {}))
                  for p, k, d, _ in b.operands(sec)]
        metrics = compare(body, target, fields)
        require(metrics['relocation_qualified'], f'body {a:#x}')
        links = bindings(im, imports, symbols, a, b, sec, target)
        rows[a] = dict(start=a, end=end, method=method, dependency=dependency,
                       dependency_units=units, symbol=name, target_body_sha256=digest(target),
                       source_body_sha256=digest(body), source_offset=len(code), relocations=fields,
                       comparison=metrics, bindings=links)
        code.extend(body)
    controls(im, list(rows.values()), code)
    print(f'{len(DISPATCH)} dispatch windows, {sum(rows[a]["end"]-a for a in DISPATCH)} bytes')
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
            if field['kind'] == 22:
                target[pos-2] ^= 1
                try:
                    compare(code, target, row['relocations'])
                except ValueError as exc:
                    require('Relaxation bytes' in str(exc), 'TLS control')
                else:
                    raise ValueError('accepted wrong TLS opcode')
                target[pos-2] ^= 1
    print(f'Checked {len(SITES)} context changes, {len(records)} opcodes, {count} redirects and TLS rewrites.')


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
