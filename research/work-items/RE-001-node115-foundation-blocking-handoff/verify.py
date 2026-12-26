"""Follow the 14 #115 Foundation scheduler calls to their worker task tables."""
import argparse
import json
from pathlib import Path
import runpy
import struct

HERE = Path(__file__).resolve().parent
PREVIOUS = HERE.parent / 'RE-001-node115-foundation-blocking'
base = runpy.run_path(str(PREVIOUS / 'verify.py'))
from bole_rate115 import SHA256, load_image
from byte_progress import compare, digest, require, relaxation_bytes

read, liner = base['read'], base['liner']
TOKIO = 'vendored-crates'
# spawn_blocking -> unique task table
TABLES = {
    0x2b3b6d0: 0x6449ec0, 0x2b3e350: 0x64499c0, 0x2b3d540: 0x64496f0,
    0x2b3b980: 0x6449e20, 0x2b3c720: 0x6449a10, 0x2b3bee0: 0x6449560,
    0x2b3b130: 0x64496a0, 0x2b3ae80: 0x644a230, 0x2b3c470: 0x644a000,
    0x2b3cfa0: 0x6449880, 0x2b3e600: 0x644a0f0, 0x2b3d7f0: 0x6449d80,
    0x2b3bc30: 0x6449b50, 0x2b3e0a0: 0x644a190,
}
SLOTS = {
    0x2b1f600: '4poll',
    0x2b2d620: '8schedule',
    0x2b2ca90: '7dealloc',
    0x2b14cf0: '15try_read_output',
    0x2b18580: '21drop_join_handle_slow',
    0x2b172b0: '17drop_abort_handle',
    0x2b2da00: '8shutdown',
}
DROPS = {
    0x2ab0780: ('42drop_in_place$LT$std..io..error..Error', 'I/O error'),
    0x2aba1d0: ('task..core..Cell$LT$tokio..runtime..blocking', 'worker task cell'),
    0x2ab55b0: ('51drop_in_place$LT$tokio..runtime..handle..Handle', 'runtime handle'),
    0x243ae40: ('99drop_in_place$LT$alloc..boxed..Box$LT$tokio..runtime..scheduler', 'setup core'),
    0x5cf8cb0: ('99drop_in_place$LT$alloc..boxed..Box$LT$tokio..runtime..scheduler', 'reset core'),
}
GOT = {
    **base['GOT'],
    0x64df4a0: ('_rjem_sdallocx', 0x635de30),
    0x64df4b0: ('5errorNtB5_5Error', 0x5ca84b0),
    0x64df590: ('_rjem_mallocx', 0x63577f0),
    0x64dfdc0: ('9drop_slow', 0x5ce8580),
    0x64e0848: ('scheduler6Handle7current', 0x5cf2b50),
    0x64e16c0: ('4next7NEXT_ID', 0x64fee40),
    0x64e17a8: ('9drop_slow', 0x5ce8620),
    0x64e17b0: ('9drop_slow', 0x5ce8880),
    0x64e17d8: ('9drop_slow', 0x5ce90f0),
    0x64e7718: ('Spawner10spawn_task', 0x5cf5100),
    0x64e64c8: ('BlockingSchedule', 0x5cee190),
    0x64dfe80: ('15can_read_output', 0x5cdb250),
    0x64df770: ('expect_failed', 0x1680bd0),
    0x64dfe88: ('rust_panic_cleanup', 0x5bb19f0),
    0x64e18e0: ('TaskIdGuard', 0x5cf6e20),
    0x64e7710: ('6worker3run', 0x5ceb1b0),
}
DIRECT = {
    **{a: marker for a, (marker, _) in DROPS.items()},
    0x2ab7860: 'task..core..Stage',
    0x2ab8fe0: 'task..core..Trailer',
    0x2abb690: '414drop_in_place',
    0x2b319b0: 'harness11cancel_task',
    0x2b33e90: '8complete',
    0x2cf0b40: 'queue..Local',
    0x5ce1e50: 'queue..Local',
    0x242fd70: 'queue..Local',
    0x5cf7ba0: 'queue..Local',
    0x5cdf410: 'native5eager7destroy',
}


def callers(im):
    base['context'](im)
    prior = json.loads((PREVIOUS / 'records.json').read_bytes())
    result = {}
    for r in prior['records'] + prior['rechecked']:
        a = r['start']
        if a in base['SETUP'].values() or a == 0x5cfa9d0:
            code = read(im, a, im.exact_fde(a)[1]-a)
            require(digest(code) == r['target_body_sha256'], 'caller')
            for link in r['bindings']:
                dest, pos = link['destination'], link['offset']
                if dest in TABLES or dest in (0x243ae40, 0x5cf8cb0):
                    require(code[pos-1] == 0xe8 and
                            a+pos+4+struct.unpack_from('<i', code, pos)[0] == dest, 'caller edge')
                    result[hex(a+pos-1)] = dest
    require(set(result.values()) == set(TABLES) | {0x243ae40, 0x5cf8cb0}, 'caller set')
    return result


def check_table(im, dest, b, section):
    data = b.data[section]
    require(data == read(im, dest, 80) == bytes(56)+struct.pack('<3Q', 88, 32, 48), 'task layout')
    result = []
    for i, ((p, k, add, (name, _, _)), (a, method)) in enumerate(
            zip(b.operands(section), SLOTS.items(), strict=True)):
        require((p, k, add) == (8*i, 1, 0) and 'task3raw'+method+'17h' in name, 'raw method')
        require(im.relative()[dest+p] == a, 'raw method address')
        result.append(dict(offset=p, address=a, source=name))
    return result


def binding(im, a, build, symbols, imports, target, operand):
    p, k, d, (label, sec, val) = operand
    disp, = struct.unpack_from('<i', target, p)
    dest = disp if k in (22, 23) else a+p+4+disp
    item = dict(offset=p, destination=dest, symbol=label)
    if k == 23:
        _, section, ptr, size = symbols[label]
        require('LOCAL_PANIC_COUNT' in label and section.startswith('.tbss.')
                and (ptr, size) == (0, 16) and d in (0, 8) and dest == -0x460+d, 'panic TLS')
        require(target[p-5:p] == b'\x64\x48\xff\x0c\x25' if not d
                else target[p-4:p] == b'\x64\xc6\x04\x25' and target[p+4] == 0, 'panic TLS use')
        return item
    require(d == -4, 'PC relative addend')
    if k == 22:
        require('7context7CONTEXT' in label and dest == -0x1130, 'context TLS')
    elif k == 9 and label == 'memcpy':
        require(imports[dest] == label, 'copy')
    elif k == 9:
        marker, resolved = GOT[dest]
        require(marker in label and im.relative()[dest] == resolved, f'GOT {dest:#x}')
        item['resolved'] = resolved
    elif k == 4 and label == '_Unwind_Resume':
        require(liner['bucket']['plt_import'](im, dest) == label, 'unwind')
    elif dest in DIRECT and k in (2, 4):
        require(DIRECT[dest] in label, f'direct {dest:#x} {label}')
    elif k == 2:
        if not sec:
            build, sec, val, _ = symbols[label]
        if a in TABLES and p == 167:
            require(val == 0 and dest == TABLES[a], 'table reference')
            item['slots'] = check_table(im, dest, build, sec)
        elif sec.startswith('.rodata.str'):
            text = build.data[sec][val:].split(b'\0', 1)[0]+b'\0'
            require(text == read(im, dest, len(text)), 'panic format')
            item['literal'] = text.hex()
        elif dest == 0x604554:
            jumps = []
            for off, kind, add, (name, _, _) in build.operands(sec):
                jump, = struct.unpack('<i', read(im, dest+off, 4))
                require('task3raw4poll' in name and kind == 2 and a+add-off == dest+jump, 'poll case')
                jumps.append(dest+jump)
            require(len(jumps) == 4, 'poll cases')
            item['cases'] = jumps
        else:
            require(val == 0, 'data start')
            item.update(base['check_data'](im, dest, build, sec))
    else:
        raise ValueError(f'unhandled {a:#x} {p} {k} {label}')
    return item


def supplemental(body, target, fields):
    # TPOFF32 is outside the catalogue. Keep these two comparisons separate.
    covered = set()
    for f in fields:
        p, k = f['offset'], f['kind']
        here = set(range(p, p+4))
        if k == 22:
            rewritten = relaxation_bytes(body, target, p, k, f['relaxation'])
            require(rewritten is not None, 'context relaxation')
            here |= rewritten
        require(k in (2, 4, 9, 22, 23) and not here & covered, 'supplemental operand')
        covered |= here
    diffs = [i for i, (x, y) in enumerate(zip(body, target, strict=True)) if x != y]
    require(set(diffs) <= covered, 'difference outside supplemental fields')
    return dict(raw_differences=diffs, unsupported_kind=23)


def controls(im, rows, extra, code):
    require(read(im, 0x5c9f140, 14) == bytes.fromhex('6448833c25a0fbffff000f94c0c3')
            and im.relative()[0x64e06b0] == 0x5c9f140, 'panic count slow path')
    redirects = 0
    for r in list(rows.values()) + extra:
        a = r['start']
        t = bytearray(read(im, a, r['end']-a))
        c = code[r['source_offset']:][:len(t)]
        fields = r['relocations']
        t[0] ^= 1
        if a in rows:
            require(not compare(c, t, fields)['relocation_qualified'], 'opcode mutation')
        else:
            try:
                supplemental(c, t, fields)
            except ValueError as ex:
                require(str(ex) == 'difference outside supplemental fields', 'supplemental rejection')
            else:
                raise ValueError('supplemental opcode mutation')
        t[0] ^= 1
        for field, link in zip(fields, r['bindings'], strict=True):
            p = field['offset']
            t[p] ^= 1
            if a in rows:
                require(compare(c, t, fields)['relocation_qualified'], 'displacement control')
            else:
                supplemental(c, t, fields)
            dest, = struct.unpack_from('<i', t, p)
            if field['kind'] not in (22, 23):
                dest += a+p+4
            require(dest != link['destination'], 'undetected redirect')
            redirects += 1
            t[p] ^= 1
    # A well-formed table can still point to the wrong method.
    for a, table in TABLES.items():
        link, = [item for item in rows[a]['bindings'] if 'slots' in item]
        require(link['destination'] == table, 'wrong task table')
        for slot in link['slots']:
            require(slot['address'] == im.relative()[table+slot['offset']], 'method')
    print(f'{len(rows)+len(extra)} opcode changes, {redirects} redirects, 98 method addresses checked.')


EXPECTED_DRIVER_RS_EXACT = ['#[global_allocator]', 'static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;', '', 'fn main() {', '    blocking::retain();', '}']

def driver_rs_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_DRIVER_RS_EXACT else 'driver.rs'

EXPECTED_VALIDATION_TXT_EXACT = ['rustc 1.95.0 (59807616e 2026-04-14)', 'binary: rustc', 'commit-hash: 59807616e1fa2540724bfbac14d7976d7e4a3860', 'commit-date: 2026-04-14', 'host: x86_64-unknown-linux-gnu', 'release: 1.95.0', 'LLVM version: 22.1.2', 'Offline build first', '26 opcode changes, 451 redirects, 98 method addresses checked.', '14 worker handoffs, 7 shared methods, two supplemental only.', '22 new, 2 rechecked, 13160 bytes total.', 'Offline build second', '26 opcode changes, 451 redirects, 98 method addresses checked.', '14 worker handoffs, 7 shared methods, two supplemental only.', '22 new, 2 rechecked, 13160 bytes total.']

def validation_txt_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_VALIDATION_TXT_EXACT else 'validation.txt'


def verify(im, directory, tasks):
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if driver_rs_exact_mismatch(open(_exact_dir / 'driver.rs').read().splitlines()):
        raise AssertionError('driver.rs exact mismatch')
    if validation_txt_exact_mismatch(open(_exact_dir / 'validation.txt').read().splitlines()):
        raise AssertionError('validation.txt exact mismatch')
    edges = callers(im)
    imports = liner['imports'](im)
    builds = {4: base['sources'](directory), 1: base['sources'](tasks)}
    rows, extra, code = {}, [], bytearray()
    specs = {
        **{a: ('pool14spawn_blocking17h', 'Tokio worker spawn_blocking', TOKIO) for a in TABLES},
        **{a: ('task3raw'+m+'17h', 'Tokio raw task '+m.lstrip('0123456789'), TOKIO)
           for a, m in SLOTS.items()},
        **{a: (marker, name+' drop', 'rust-core') for a, (marker, name) in DROPS.items()},
    }
    for a, (marker, method, dep) in specs.items():
        end = im.exact_fde(a)[1]
        target = read(im, a, end-a)
        units = 1 if a in SLOTS else 4
        functions, symbols = builds[units]
        name, b, sec = next((n, b, s) for n, b, s in functions
                             if marker in n and len(b.data[s]) == end-a)
        body = b.data[sec]
        ops = list(b.operands(sec))
        fields = [dict(offset=p, kind=k, addend=d,
                       **({'relaxation': 'gottpoff-ie-le'} if k == 22 else {}))
                  for p, k, d, _ in ops]
        links = [binding(im, a, b, symbols, imports, target, op) for op in ops]
        row = dict(start=a, end=end, method=method, dependency=dep, units=units, symbol=name,
                   target_body_sha256=digest(target), source_body_sha256=digest(body),
                   source_offset=len(code), relocations=fields, bindings=links)
        code.extend(body)
        if any(k == 23 for _, k, _, _ in ops):
            extra.append(dict(row, diagnostic=supplemental(body, target, fields)))
            continue
        metrics = compare(body, target, fields)
        require(metrics['relocation_qualified'], f'body {a:#x}')
        rows[a] = dict(row, comparison=metrics)
    require([r['start'] for r in extra] == [0x2b1f600, 0x2b18580], 'supplemental paths')
    controls(im, rows, extra, code)
    print(f'{len(TABLES)} worker handoffs, {len(SLOTS)} shared methods, two supplemental only.')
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
    return dict(target_sha256=SHA256, records=records, rechecked=rechecked, supplemental=extra, callers=edges), code


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("tasks", type=Path)
    parser.add_argument("--save", action="store_true")
    args = parser.parse_args()
    doc, code = verify(load_image(), args.directory, args.tasks)
    for filename, content in [("records.json", json.dumps(doc, indent=2) + "\n"),
                              ("rebuilt.hex", code.hex() + "\n")]:
        path = HERE / filename
        if args.save:
            path.write_text(content)
        else:
            require(path.read_text() == content, f"changed {filename}")
