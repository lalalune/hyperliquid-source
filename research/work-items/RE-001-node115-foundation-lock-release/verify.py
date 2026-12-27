"""RE-001. Bind node #115 lock scope exits to their diagnostics and TLS."""
import argparse
from collections import Counter
import json
from pathlib import Path
import runpy
import struct
import capstone

HERE = Path(__file__).resolve().parent
occ = runpy.run_path(str(HERE.parent / 'RE-001-node115-foundation-occurrences/verify.py'))
from bole_rate115 import SHA256, load_image
from byte_progress import compare, digest, require

lock = occ["lock"]
Build, read = lock["Build"], lock["read"]
# Release, TLS destructor, three adapters, Id and Option<Row> formatters,
# Row formatter, limited writer vtable and its last two slots.
GROUPS = [
    (0x156f3b0, 0x15b6ca0, 0x14ce760, 0x14ce960, 0x14ce4e0, 0x1544000, 0x15d4f40,
     0x15440e0, 0x63fa498, 0x14c3e40, 0x14c3f60),
    (0x26e2610, 0x26a05d0, 0x2600610, 0x25fff10, 0x25ffc10, 0x29af7e0, 0x22f3e60,
     0x29af520, 0x6433888, 0x25f79f0, 0x25f7d20),
    (0x4787f20, 0x4780330, 0x4769f70, 0x476a0f0, 0x476a070, 0x4772eb0, 0x477dd40,
     0x4773140, 0x6496410, 0x4767320, 0x4767420),
    (0x4ecd950, 0x4e39190, 0x582a220, 0x58296a0, 0x5829920, 0x4f0da40, 0x4d9ac60,
     0x4f0de70, 0x64b0ec0, 0x57d66c0, 0x57d6880),
]
GOT = {
    0x64e09a8: ('18panic_access_error', 0x5c9d1c0),
    0x64e0510: ('10linux_like8register', 0x5ca0d20),
    0x64e0a90: ('10occurrence', 0x1563d10),
    0x64e0a98: ('impyNtB9_7Display3fmt', 0x1689420),
    0x64df4b8: ('7__eprint', 0x5c9b900),
    0x64e12e0: ('22panic_already_borrowed', 0x1680b70),
    0x64e0120: ('9ArgumentsNtB5_7Display3fmt', 0x1688720),
    0x64df6f0: ('3fmt5write', 0x1680500),
    0x64df4a0: ('_rjem_sdallocx', 0x635de30),
}
TEMPLATE = b'\x08[error] \xc0\x0b @@ [self: \xc0\x15] @ [popped_lock_id: \xc0\x10] n_occurrences=\xc0\x01\n\0'
LITERALS = {
    0x43cae9: TEMPLATE, 0x444a53: b'base/src/lock_id.rs', 0x43b857: b'\xc0\0',
    **{a: b'bad lock_id' for a in (0x467870, 0x5f4303, 0x7e1ca1, 0x918806)},
    **{a: b'[...]' for a in (0x464cab, 0x5f2605, 0x7e13e7, 0x9365e2)},
}
SITES = {
    0x154c458: 'e8532f0200', 0x154c4b9: 'e8f22e0200', 0x15d399e: 'e80dbaf9ff',
    0x2a253c7: 'e844d2cbff',
    **{a: v.hex() for a, v in LITERALS.items()},
}
for root, *_ in GROUPS:
    SITES[root + 10] = '488b1f48c707000000004885db'
    SITES[root + 29] = '49c7c680eeffff'
    SITES[root + 284] = 'c744243867000000'


def context(im):
    for site, raw in SITES.items():
        require(read(im, site, len(raw)//2) == bytes.fromhex(raw), f'site {site:#x}')
    lock['context'](im)
    return {hex(a): s for a, s in SITES.items()}


def callers(im):
    targets = {g[0] for g in GROUPS}
    section = im.named[".text"]
    start = section["address"]
    text = read(im, start, section["size"])
    i = -1
    hits = {}
    while (i := text.find(b'\xe8', i+1)) >= 0 and i+5 <= len(text):
        dest = start + i + 5 + struct.unpack_from("<i", text, i+1)[0]
        if dest in targets:
            parent, end = im.fde(start + i)
            require(start+i+5 <= end, "instruction extent")
            hits.setdefault(parent, {})[start+i] = dest
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    result = []
    for a, calls in sorted(hits.items()):
        end = im.exact_fde(a)[1]
        raw = read(im, a, end-a)
        found = {}
        for site, size, op, arg in md.disasm_lite(raw, a):
            if site in calls:
                require(size == 5 and op == "call" and int(arg, 16) == calls[site], "decoded call")
                found[site] = calls[site]
        require(found == calls, "all calls decoded")
        result.append(dict(address=hex(a), size=len(raw), target_sha256=digest(raw),
                           calls={hex(k): hex(v) for k,v in calls.items()}))
    counts = Counter(d for calls in hits.values() for d in calls.values())
    require([counts[g[0]] for g in GROUPS] == [12,258,3,162], "call counts")
    print(f'{sum(counts.values())} direct calls across {len(result)} FDEs.')
    return result


def inputs(directory):
    index, symbols = {}, {}
    for path in sorted(directory.glob('driver.*.rcgu.o')):
        b = Build(path.read_bytes())
        for (name, sec, v), (_, info, _, _, _, size) in zip(
                b.symbols, struct.iter_unpack('<IBBHQQ', b.data['.symtab']), strict=True):
            if name and sec:
                symbols[name] = b, sec, v, size
                if info & 15 == 2 and sec.startswith('.text.') and not v and size == len(b.data[sec]):
                    index[name] = b, sec
    return index, symbols


def location(im, dest, b, sec):
    (p, k, d, (_, path, base)), = b.operands(sec)
    require((p,k) == (0,1), "location")
    _, length, line, col = struct.unpack("<QQII", b.data[sec])
    file = b.data[path][base+d:base+d+length].decode()
    loc = im.location(dest, im.relative())
    if dest in (0x6401240,0x6443cf0,0x6496440,0x649f858):
        require(loc == ('library/std/src/thread/local.rs',479,25)
                and file.endswith(loc[0]) and (line,col) == loc[1:], "TLS panic")
    else:
        source = Path(file).resolve()
        require(dest in (0x64015a0,0x6443e00,0x64964b8,0x649f918) and
                loc == ('base/src/lock_id.rs',101,70) and
                source == HERE.parents[2]/'src/node115-base/src/lock_id.rs' and
                source.read_text().splitlines()[line-1][col-1:].startswith('borrow_mut()'),
                "stack borrow")
    return dict(location=loc, source=[file,line,col])


EXPECTED_VALIDATION_TXT_EXACT = ['rustc 1.95.0 (59807616e 2026-04-14)', 'binary: rustc', 'commit-hash: 59807616e1fa2540724bfbac14d7976d7e4a3860', 'commit-date: 2026-04-14', 'host: x86_64-unknown-linux-gnu', 'release: 1.95.0', 'LLVM version: 22.1.2', 'Offline build a', '435 direct calls across 150 FDEs.', '0x156f3b0 scoped lock release 441/515 raw', '0x15b6ca0 held stack destructor 26/30 raw', '0x14ce760 lock release message 100/120 raw', '0x14ce960 lock release identity diagnostic 101/120 raw', '0x14ce4e0 lock release row diagnostic 101/120 raw', '0x15d4f40 optional lock row Debug 308/344 raw', '0x26e2610 scoped lock release 440/515 raw', '0x26a05d0 held stack destructor 26/30 raw', '0x2600610 lock release message 100/120 raw', '0x25fff10 lock release identity diagnostic 101/120 raw', '0x25ffc10 lock release row diagnostic 100/120 raw', '0x22f3e60 optional lock row Debug 310/344 raw', '0x4787f20 scoped lock release 440/515 raw', '0x4780330 held stack destructor 26/30 raw', '0x4769f70 lock release message 100/120 raw', '0x476a0f0 lock release identity diagnostic 102/120 raw', '0x476a070 lock release row diagnostic 101/120 raw', '0x477dd40 optional lock row Debug 308/344 raw', '0x4ecd950 scoped lock release 444/515 raw', '0x4e39190 held stack destructor 26/30 raw', '0x582a220 lock release message 103/120 raw', '0x58296a0 lock release identity diagnostic 102/120 raw', '0x5829920 lock release row diagnostic 102/120 raw', '0x4d9ac60 optional lock row Debug 310/344 raw', 'Checked 27 context changes, 24 opcodes, 172 redirects and TLS rewrites.', '10 new, 14 rechecked, 4996 bytes total.', 'Offline build b', '435 direct calls across 150 FDEs.', '0x156f3b0 scoped lock release 441/515 raw', '0x15b6ca0 held stack destructor 26/30 raw', '0x14ce760 lock release message 100/120 raw', '0x14ce960 lock release identity diagnostic 101/120 raw', '0x14ce4e0 lock release row diagnostic 101/120 raw', '0x15d4f40 optional lock row Debug 308/344 raw', '0x26e2610 scoped lock release 440/515 raw', '0x26a05d0 held stack destructor 26/30 raw', '0x2600610 lock release message 100/120 raw', '0x25fff10 lock release identity diagnostic 101/120 raw', '0x25ffc10 lock release row diagnostic 100/120 raw', '0x22f3e60 optional lock row Debug 310/344 raw', '0x4787f20 scoped lock release 440/515 raw', '0x4780330 held stack destructor 26/30 raw', '0x4769f70 lock release message 100/120 raw', '0x476a0f0 lock release identity diagnostic 102/120 raw', '0x476a070 lock release row diagnostic 101/120 raw', '0x477dd40 optional lock row Debug 308/344 raw', '0x4ecd950 scoped lock release 444/515 raw', '0x4e39190 held stack destructor 26/30 raw', '0x582a220 lock release message 103/120 raw', '0x58296a0 lock release identity diagnostic 102/120 raw', '0x5829920 lock release row diagnostic 102/120 raw', '0x4d9ac60 optional lock row Debug 310/344 raw', 'Checked 27 context changes, 24 opcodes, 172 redirects and TLS rewrites.', '10 new, 14 rechecked, 4996 bytes total.', 'test lock_id::tests::release_forgets_both_directions_but_keeps_unrelated_pairs ... ok', 'test lock_id::tests::release_reports_missing_and_wrong_rows_after_removing_them ... ok', '     Running tests/lock_tracking.rs (work/foundation-wave20-integrated/test-liner/debug/deps/lock_tracking-01ca6736ed416776)', '', 'running 6 tests', 'test constructor_captures_caller_and_assigns_distinct_identities_to_the_same_name ... ok', 'test recursive_tracking_pushes_a_duplicate_but_skips_reverse_checks ... ok', 'test identity_hash_starts_with_serial_despite_the_physical_layout ... ok', 'test first_witness_survives_repetition_and_reversals_on_another_thread ... ok', 'test lazy_reentry_releases_unused_payload_and_unwinding_restores_stack ... ok', 'test stale_name_diagnostic_uses_the_missing_serial ... ok', '', 'test result: ok. 6 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s']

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
    index, symbols = inputs(directory)
    imports = lock["liner"]["imports"](im)
    pop, = [n for n in index if 'lock_id..Pop' in n and '4drop17h' in n]

    def child(name, pos):
        b, sec = index[name]
        ref, = [r for p,_,_,(r,_,_) in b.operands(sec) if p == pos]
        return ref.removeprefix('.text.')

    selected, support, tables = {}, {}, {}
    for a, tls, message, ident, row, id_fmt, opt_fmt, row_fmt, table, char, fmt in GROUPS:
        selected[a] = pop, 'scoped lock release', None
        selected[tls] = child(pop,80), 'held stack destructor', 'rust-std'
        selected[message] = child(pop,379), 'lock release message', None
        selected[ident] = child(pop,407), 'lock release identity diagnostic', None
        selected[row] = child(pop,435), 'lock release row diagnostic', None
        selected[opt_fmt] = child(selected[row][0],26), 'optional lock row Debug', 'rust-core'
        support[id_fmt] = child(selected[ident][0],26)
        support[row_fmt] = child(selected[opt_fmt][0],0x9d)
        tables[table] = [0x14cd3b0, char, fmt]
    support[0x1563d10] = child(pop,312)
    support[0x5c842e0] = child(pop,298)
    checked = []
    for a, name in support.items():
        b, sec = index[name]
        raw, target = b.data[sec], occ['target'](im, a)
        masks = [dict(offset=p, kind=k, addend=d) for p,k,d,_ in b.operands(sec)]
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
            dest = disp if k == 22 else a+p+4+disp
            field = dict(offset=p, kind=k, addend=d)
            link = dict(offset=p, destination=dest, symbol=label)
            if k == 22:
                field['relaxation'] = 'gottpoff-ie-le'
                owner, tls, ptr, size = symbols[label]
                require('lock_id4HELD' in label and (ptr,size,disp) == (0,40,-0x1180), 'TLS')
                require(tls.startswith('.tdata.') and owner.data[tls] == struct.pack('<5Q',0,0,8,0,0)
                        == read(im, im.named['.tdata']['address'],40), 'initial TLS')
            elif k == 9 and label == 'bcmp':
                require(imports[dest] == label, 'bcmp')
            elif k == 9:
                marker, resolved = GOT[dest]
                require(marker in label and im.relative()[dest] == resolved, 'GOT')
                link['resolved'] = resolved
            elif k in (2,4) and dest in chosen:
                require(label.removeprefix('.text.') == chosen[dest], "call")
            else:
                require(k == 2, "data")
                owner, section, ptr = (b,s,v) if s else symbols[label][:3]
                data = owner.data[section][ptr:]
                if dest in LITERALS:
                    require(data.startswith(LITERALS[dest]), "literal")
                    link['literal'] = LITERALS[dest].hex()
                elif dest in tables:
                    require(data == read(im,dest,48), "limited writer")
                    for i, ((off,kind,add,(sym,_,_)), expected, marker) in enumerate(zip(
                            owner.operands(section), tables[dest],
                            ('9write_str','10write_char','9write_fmt'), strict=True)):
                        require((off,kind,add) == (24+8*i,1,0) and marker in sym and
                                im.relative()[dest+off] == expected, 'writer method')
                    link["methods"] = tables[dest]
                elif dest in occ["LITERALS"] or dest == 0x64078f8:
                    link.update(occ['data_binding'](im,dest,owner,section,ptr,chosen))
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
