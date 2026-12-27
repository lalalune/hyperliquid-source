"""RE-001. TLS acquisitions and lock order collection on node #115."""
import argparse
from collections import Counter
import json
from pathlib import Path
import runpy
import struct

import capstone

HERE = Path(__file__).resolve().parent
release = runpy.run_path(str(HERE.parent / 'RE-001-node115-foundation-lock-release/verify.py'))
from bole_rate115 import SHA256, load_image
from byte_progress import compare, digest, require

occ, lock, read = release["occ"], release["lock"], release["read"]
# The same ordering as release.GROUPS. One collector per group, with its
# two allocation helpers and the violation / stack formatting paths.
TLS = ((0x15d3400, 0x15d3a10, 0x15d40f0, 0x15d46d0), (), (0x476a390,), ())
COLLECT = (
    (0x153fc80, 0x14cac50, 0x14cab60),
    (0x2343b10, 0x231e050, 0x231dc90),
    (0x477d230, 0x4787e90, 0x4787da0),
    (0x5b6f7f0, 0x5963a10, 0x5963650),
)
VIOLATIONS = (
    (0x14ce7e0, 0x15344a0, 0x63fe798, 0x15441c0),
    (0x2600510, 0x22f51c0, 0x6433420, 0x29af630),
    (0x4769ff0, 0x477c340, 0x6496df0, 0x4773220),
    (0x5829e20, 0x5b08790, 0x64a18d0, 0x4f0dc00),
)
STACK = (
    (0x14ce560, 0x1534090, 0x63fe738, 0x15440e0),
    (0x2600290, 0x22f4d30, 0x64334a0, 0x29af520),
    (0x476a170, 0x477c270, 0x6496dd0, 0x4773140),
    (0x5829f20, 0x5b086c0, 0x64a1930, 0x4f0de70),
)
GOT = {
    **release['GOT'], **occ['GOT'],
    0x64df480: ('_rjem_malloc', 0x6355830),
    0x64df498: ('12handle_error', 0x141e264),
    0x64df580: ('_rjem_rallocx', 0x635a790),
    0x64df588: ('_rjem_realloc', 0x635a7a0),
    0x64df590: ('_rjem_mallocx', 0x63577f0),
    0x64e0098: ('8grow_one', 0x14caaf0),
    0x64e0f20: ('7lock_id7observe', 0x154b3b0),
    0x64e1090: ('30panic_already_mutably_borrowed', 0x1680ba0),
}
LITERALS = {
    **occ['LITERALS'], **release['LITERALS'],
    0x446c22: b'\x08[error] \xc0\x1f @@ [lock_ordering_violations: \xc0\x10] n_occurrences=\xc0\x01\n\0',
    0x432670: b'\x08[error] \xc0\x0b @@ [self: \xc0\x0c] @ [stack: \xc0\x10] n_occurrences=\xc0\x01\n\0',
    **{a: b'lock ordering violations' for a in (0x469c49, 0x7e13ec)},
    **{a: b'recursive lock' for a in (0x469c61, 0x7e1404)},
}
SITES = {
    0x154c2ff: '488d3db21aeb04', 0x154c313: 'e8d87d0800',
    0x154c31d: '4084ed0f8523010000',
    0x466fe2: b'unexpected rayon thread index'.hex(),
}
for group in TLS:
    for start in group:
        SITES[start + 28] = 'ff10'
        SITES[start + 458] = 'c78424200100005f000000'
        SITES[start + 981] = 'c78424d80000006d000000'


def context(im):
    for site, value in SITES.items():
        require(read(im, site, len(value)//2).hex() == value, f'site {site:#x}')
    require(im.relative()[0x63fddb8] == 0x154d330, "stack accessor")
    return {hex(k): v for k,v in SITES.items()}


def callers(im):
    """Check direct collector edges inside independently identified release callers."""
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    result, counts = [], Counter()
    for row in release['callers'](im):
        base = int(row['address'], 16)
        raw = read(im, base, row['size'])
        i, = [i for i,g in enumerate(release['GROUPS']) if set(row['calls'].values()) == {hex(g[0])}]
        collector = COLLECT[i][0]
        calls, adapters = [], {}
        for pc, size, op, arg in decoder.disasm_lite(raw, base):
            if op == 'call' and arg == hex(collector):
                calls.append(pc)
            if op == 'lea' and 'rip' in arg:
                dest = pc + size + struct.unpack_from('<i', raw, pc+size-base-4)[0]
                if dest in (VIOLATIONS[i][0], STACK[i][0]):
                    adapters[hex(pc)] = hex(dest)
        if not calls:
            continue
        require(len(calls) == 1 and set(adapters.values()) ==
                {hex(VIOLATIONS[i][0]), hex(STACK[i][0])}, f'adapters {base:#x}')
        counts[i] += 1
        result.append(dict(address=hex(base), collector=hex(collector), call=hex(calls[0]),
                           adapters=adapters, target_sha256=digest(raw)))
    require([counts[i] for i in range(4)] == [4,86,1,54], 'collector counts')
    print(f'{len(result)} collector calls with both diagnostic adapters.')
    return result


def location(im, dest, b, sec):
    if dest in (0x6401240,0x6496440):
        return release['location'](im,dest,b,sec)
    (p, k, d, (_, path, base)), = b.operands(sec)
    require((p,k) == (0,1), 'location')
    _, length, line, col = struct.unpack('<QQII', b.data[sec])
    file = b.data[path][base+d:base+d+length].decode()
    src = Path(file).resolve()
    require(src == HERE.parents[2]/'src/node115-base/src/lock_id.rs', 'source')
    sites = {
        0x6401558: ((73,43), 'borrow();'),
        0x6401588: ((98,27), 'borrow_mut().push('),
        0x6401570: ((108,43), 'borrow().clone()'),
    }
    expected, text = sites[dest - (0x6496470-0x6401558) if dest >= 0x6496470 else dest]
    loc = im.location(dest, im.relative())
    require(loc == ('base/src/lock_id.rs', *expected) and
            src.read_text().splitlines()[line-1][col-1:].startswith(text), 'borrow site')
    return dict(location=loc, source=[file,line,col])


EXPECTED_VALIDATION_TXT_EXACT = ['rustc 1.95.0 (59807616e 2026-04-14)', 'binary: rustc', 'commit-hash: 59807616e1fa2540724bfbac14d7976d7e4a3860', 'commit-date: 2026-04-14', 'host: x86_64-unknown-linux-gnu', 'release: 1.95.0', 'LLVM version: 22.1.2', 'Offline build a', '435 direct calls across 150 FDEs.', '145 collector calls with both diagnostic adapters.', '0x15d3400 lock acquisition LocalKey::with 1333/1501 raw', '0x15d3a10 lock acquisition LocalKey::with 1333/1501 raw', '0x15d40f0 lock acquisition LocalKey::with 1334/1501 raw', '0x15d46d0 lock acquisition LocalKey::with 1333/1501 raw', '0x153fc80 lock violation collection 489/525 raw', '0x14cac50 lock violation reserve 130/142 raw', '0x14cab60 lock vector finish_grow 217/233 raw', '0x14ce7e0 lock violations diagnostic 101/120 raw', '0x15344a0 lock violations Debug 195/211 raw', '0x14ce560 lock held stack diagnostic 101/120 raw', '0x1534090 lock held stack Debug 189/205 raw', '0x2343b10 lock violation collection 489/525 raw', '0x231e050 lock violation reserve 130/142 raw', '0x231dc90 lock vector finish_grow 217/233 raw', '0x2600510 lock violations diagnostic 100/120 raw', '0x22f51c0 lock violations Debug 195/211 raw', '0x2600290 lock held stack diagnostic 100/120 raw', '0x22f4d30 lock held stack Debug 189/205 raw', '0x476a390 lock acquisition LocalKey::with 1335/1501 raw', '0x477d230 lock violation collection 491/525 raw', '0x4787e90 lock violation reserve 130/142 raw', '0x4787da0 lock vector finish_grow 217/233 raw', '0x4769ff0 lock violations diagnostic 101/120 raw', '0x477c340 lock violations Debug 195/211 raw', '0x476a170 lock held stack diagnostic 101/120 raw', '0x477c270 lock held stack Debug 189/205 raw', '0x5b6f7f0 lock violation collection 497/525 raw', '0x5963a10 lock violation reserve 132/142 raw', '0x5963650 lock vector finish_grow 221/233 raw', '0x5829e20 lock violations diagnostic 103/120 raw', '0x5b08790 lock violations Debug 197/211 raw', '0x5829f20 lock held stack diagnostic 103/120 raw', '0x5b086c0 lock held stack Debug 191/205 raw', '0x14caaf0 held stack grow_one 95/100 raw', 'Checked 19 context changes, 34 opcodes, 348 redirects.', '16 new, 18 rechecked, 13829 bytes total.', 'Offline build b', '435 direct calls across 150 FDEs.', '145 collector calls with both diagnostic adapters.', '0x15d3400 lock acquisition LocalKey::with 1333/1501 raw', '0x15d3a10 lock acquisition LocalKey::with 1333/1501 raw', '0x15d40f0 lock acquisition LocalKey::with 1334/1501 raw', '0x15d46d0 lock acquisition LocalKey::with 1333/1501 raw', '0x153fc80 lock violation collection 489/525 raw', '0x14cac50 lock violation reserve 130/142 raw', '0x14cab60 lock vector finish_grow 217/233 raw', '0x14ce7e0 lock violations diagnostic 101/120 raw', '0x15344a0 lock violations Debug 195/211 raw', '0x14ce560 lock held stack diagnostic 101/120 raw', '0x1534090 lock held stack Debug 189/205 raw', '0x2343b10 lock violation collection 489/525 raw', '0x231e050 lock violation reserve 130/142 raw', '0x231dc90 lock vector finish_grow 217/233 raw', '0x2600510 lock violations diagnostic 100/120 raw', '0x22f51c0 lock violations Debug 195/211 raw', '0x2600290 lock held stack diagnostic 100/120 raw', '0x22f4d30 lock held stack Debug 189/205 raw', '0x476a390 lock acquisition LocalKey::with 1335/1501 raw', '0x477d230 lock violation collection 491/525 raw', '0x4787e90 lock violation reserve 130/142 raw', '0x4787da0 lock vector finish_grow 217/233 raw', '0x4769ff0 lock violations diagnostic 101/120 raw', '0x477c340 lock violations Debug 195/211 raw', '0x476a170 lock held stack diagnostic 101/120 raw', '0x477c270 lock held stack Debug 189/205 raw', '0x5b6f7f0 lock violation collection 497/525 raw', '0x5963a10 lock violation reserve 132/142 raw', '0x5963650 lock vector finish_grow 221/233 raw', '0x5829e20 lock violations diagnostic 103/120 raw', '0x5b08790 lock violations Debug 197/211 raw', '0x5829f20 lock held stack diagnostic 103/120 raw', '0x5b086c0 lock held stack Debug 191/205 raw', '0x14caaf0 held stack grow_one 95/100 raw', 'Checked 19 context changes, 34 opcodes, 348 redirects.', '16 new, 18 rechecked, 13829 bytes total.', 'research/work-items/RE-001-node115-foundation-lock-order pair verified', 'research/work-items/RE-001-node115-foundation-occurrences pair verified', 'research/work-items/RE-001-node115-foundation-lock-names pair verified', 'research/work-items/RE-001-node115-foundation-lock-release pair verified', '     Running tests/lock_tracking.rs (work/foundation-wave20-integrated/test-liner/debug/deps/lock_tracking-01ca6736ed416776)', '', 'running 8 tests', 'test identity_hash_starts_with_serial_despite_the_physical_layout ... ok', 'test recursive_tracking_pushes_a_duplicate_but_skips_reverse_checks ... ok', 'test scoped_uses_caller_locations_and_keeps_first_order_after_reversals ... ok', 'test lazy_reentry_releases_unused_payload_and_unwinding_restores_stack ... ok', 'test constructor_captures_caller_and_assigns_distinct_identities_to_the_same_name ... ok', 'test first_witness_survives_repetition_and_reversals_on_another_thread ... ok', 'test scoped_restores_the_stack_after_growth_and_recursive_unwinding ... ok', 'test stale_name_diagnostic_uses_the_missing_serial ... ok', '', 'test result: ok. 22 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s', 'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 5 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 5 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 11 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 4 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 8 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s', 'test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.33s', 'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 5 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.21s', 'test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 6 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s', 'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s', 'test result: ok. 4 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 6 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s']

def validation_txt_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_VALIDATION_TXT_EXACT else 'validation.txt'


def verify(im, directory):
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if validation_txt_exact_mismatch(open(_exact_dir / 'validation.txt').read().splitlines()):
        raise AssertionError('validation.txt exact mismatch')
    observations = context(im)
    refs = callers(im)
    index, symbols = release['inputs'](directory)
    imports = lock['liner']['imports'](im)
    tls, = [n for n,(b,s) in index.items() if 'LocalKey' in n and '4with' in n and len(b.data[s]) == 1501]

    def child(name, pos):
        b, sec = index[name]
        ref, = [r for p,_,_,(r,_,_) in b.operands(sec) if p == pos]
        return ref.removeprefix('.text.')

    selected, support, tables = {}, {}, {}
    collect = child(tls,346)
    reserve = child(collect,335)
    finish = child(reserve,96)
    require('SpecFromIter' in collect and 'do_reserve_and_handle' in reserve and
            'finish_grow' in finish, 'allocation chain')
    for i,(pop,_,message,ident,_,_,_,_,table,char,fmt) in enumerate(release['GROUPS']):
        for a in TLS[i]:
            selected[a] = tls, 'lock acquisition LocalKey::with', 'rust-std'
            support[pop] = child(tls,1439)
            support[message] = child(tls,570)
            support[ident] = child(tls,1126)
        a,b,c = COLLECT[i]
        selected[a] = collect, 'lock violation collection', 'rust-alloc'
        selected[b] = reserve, 'lock violation reserve', 'rust-alloc'
        selected[c] = finish, 'lock vector finish_grow', 'rust-alloc'
        tables[table] = [0x14cd3b0, char, fmt]
        for desc,pos,group in [('violations',592,VIOLATIONS), ('held stack',1151,STACK)]:
            adapter, debug, vt, method = group[i]
            name = child(tls,pos)
            selected[adapter] = name, f'lock {desc} diagnostic', None
            debug_name = child(name,26)
            selected[debug] = debug_name, f'lock {desc} Debug', 'rust-core'
            owner, sec = index[debug_name]
            ref, = [r for p,_,_,r in owner.operands(sec) if p == (85 if pos == 592 else 82)]
            owner, slot, _ = (owner,ref[1],ref[2]) if ref[1] else symbols[ref[0]][:3]
            (_,_,_,(label,_,_)), = owner.operands(slot)
            support[method] = label
            tables[vt] = [method]
    support[0x1563d10] = child(tls,492)
    support[0x5c842e0] = child(tls,475)
    grow = child(tls,718)
    selected[0x14caaf0] = grow, 'held stack grow_one', 'rust-alloc'
    # Different codegen units emitted identical finish_grow functions.
    alias = child(grow,54)
    def emitted(name):
        b, sec = index[name]
        return b.data[sec], [(p,k,d,n) for p,k,d,(n,_,_) in b.operands(sec)]
    require('finish_grow' in alias and emitted(alias) == emitted(finish), 'finish_grow alias')
    checked = []
    for a, name in support.items():
        b, sec = index[name]
        raw, target = b.data[sec], occ['target'](im, a)
        masks = [dict(offset=p, kind=k, addend=d) for p,k,d,_ in b.operands(sec)]
        for field in masks:
            if field["kind"] == 22:
                require(a in (0x156f3b0,0x4787f20) and struct.unpack_from("<i",target,field["offset"])[0] == -0x1180, "release TLS")
                field["relaxation"] = "gottpoff-ie-le"
        metrics = compare(raw, target, masks)
        require(metrics["relocation_qualified"], f"support {a:#x}")
        checked.append(dict(address=hex(a), name=name, source_hex=raw.hex(), relocations=masks,
                            target_sha256=digest(target), comparison=metrics))
    chosen = {a: r[0] for a,r in selected.items()} | support
    rows, code = {}, bytearray()
    for a,(name,method,dep) in selected.items():
        b, sec = index[name]
        raw, target = b.data[sec], occ['target'](im, a)
        fields, links = [], []
        for p,k,d,(label,s,v) in b.operands(sec):
            require(d == -4, "addend")
            disp, = struct.unpack_from('<i', target, p)
            dest = a+p+4+disp
            field = dict(offset=p, kind=k, addend=d)
            link = dict(offset=p, destination=dest, symbol=label)
            if k == 9 and label in ('bcmp','memcpy'):
                require(imports[dest] == label, 'import')
            elif k == 4 and label == '_Unwind_Resume':
                require(lock['liner']['bucket']['plt_import'](im, dest) == label, 'unwind')
            elif k == 9:
                marker, resolved = GOT[dest]
                require(marker in label and im.relative()[dest] == resolved, 'GOT')
                if resolved in chosen:
                    require(chosen[resolved] == label, 'GOT symbol')
                link['resolved'] = resolved
            elif k in (2,4) and dest in chosen:
                expected = alias if a == 0x14caaf0 and dest == 0x14cab60 else chosen[dest]
                require(label.removeprefix('.text.') == expected, "call")
            else:
                require(k == 2, "data")
                owner, section, ptr = (b,s,v) if s else symbols[label][:3]
                data = owner.data[section][ptr:]
                if dest in LITERALS:
                    require(data.startswith(LITERALS[dest]) and read(im,dest,len(LITERALS[dest])) == LITERALS[dest], "literal")
                    link['literal'] = LITERALS[dest].hex()
                elif dest in tables:
                    slots = tables[dest]
                    require(len(data) == 24 + 8*len(slots) and data == read(im,dest,len(data)), "table")
                    for i, ((off,kind,add,(sym,_,_)), expected) in enumerate(zip(
                            owner.operands(section), slots, strict=True)):
                        marker = ('9write_str','10write_char','9write_fmt')[i] if len(slots)==3 else 'Debug'
                        require((off,kind,add) == (24+8*i,1,0) and marker in sym and
                                im.relative()[dest+off] == expected and
                                chosen.get(expected, sym) == sym, 'table method')
                    link["methods"] = slots
                else:
                    link.update(location(im,dest,owner,section))
            fields.append(field)
            links.append(link)
        metrics = compare(raw, target, fields)
        require(metrics['relocation_qualified'], f'body {a:#x}')
        rows[a] = dict(start=a, end=a+len(raw), method=method, dependency=dep, symbol=name,
                       target_body_sha256=digest(target), source_body_sha256=digest(raw),
                       source_offset=len(code), comparison=metrics, relocations=fields, bindings=links)
        code.extend(raw)
        print(f'{a:#x} {method} {metrics["raw_equal_bytes"]}/{len(raw)} raw')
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
    return dict(target_sha256=SHA256, records=records, rechecked=rechecked, context=observations, callers=refs, supporting=checked), code


def check_code(row, code, target):
    result = compare(code, target, row['relocations'])
    require(result['relocation_qualified'], 'opcode')
    for field, link in zip(row['relocations'], row['bindings'], strict=True):
        pos = field['offset']
        disp, = struct.unpack_from('<i', target, pos)
        dest = row['start'] + pos + 4 + disp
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
    print(f'Checked {len(SITES)} context changes, {len(records)} opcodes, {count} redirects.')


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
