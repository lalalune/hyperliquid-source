"""RE-001. Named tasks, the Once callback and scheduled observer polling on #115."""
import argparse
from pathlib import Path
import json
import runpy
import struct

HERE = Path(__file__).resolve().parent
reg = runpy.run_path(str(HERE.parent / 'RE-001-node115-foundation-registration/verify.py'))
from bole_rate115 import SHA256, load_image
from byte_progress import digest, require, summarize

cal, read, symbol = (reg[k] for k in ('cal', 'read_at', 'symbol'))
ONCE, SHIM, OBS, DROP = 0x15d2fb0, 0x15d8690, 0x15d6e00, 0x15d9ca0
HANDOFF, WAIT, SPAWN, TIMER = 0x15d6730, 0x15d5cb0, 0x15ca9e0, 0x15df190
# Task allocation size, payload table, payload release and poll.
BOXES = {
    0x15d6230: (160, 0x64012e8, 0x15e04b0, 0x15d5b00),
    0x2a90f00: (176, 0x64471f0, 0x2aabbc0, 0x2a6a7e0),
    0x2a90fe0: (2464, 0x6447210, 0x2a998b0, 0x2afa140),
    0x2a910c0: (6864, 0x6447250, 0x2a9f4a0, 0x2af77f0),
    0x2a911a0: (640, 0x6447230, 0x2a98d90, 0x2ae1360),
}
METHODS = {
    **{a: ('5sched6launch17h', f'box {size}-byte task for named launch', None)
       for a, (size, *_) in BOXES.items()},
    0x15d6310: ('5sched8incoming17h', 'forward task with flag', None),
    0x15d6ef0: ('5sched8optional17h', 'optional task name', None),
    OBS: ('9scheduled8observer28', 'scheduled observer poll', None),
    ONCE: ('Once9call_once28', 'observer Once callback', 'rust-std'),
    SHIM: ('vtable.shim', 'observer Once shim', 'rust-core'),
    DROP: ('scheduled..observer$', 'release observer', 'rust-core'),
    0x15dacd0: ('161drop_in_place', 'release pinned future', 'rust-core'),
    0x15df2a0: ('scheduled..wait$', 'release optional wait', 'rust-core'),
    0x15e00c0: ('scheduled..timer_wait$', 'release timer wait', 'rust-core'),
    0x15ddc80: ('46drop_in_place$LT$tokio..time..sleep..Sleep', 'release Sleep', 'rust-core'),
    0x15e7680: ('72_$LT$alloc..boxed..Box', 'Box release', 'rust-alloc'),
}
GAPS = {HANDOFF: '5sched7handoff17h', WAIT: '9scheduled4wait28',
        SPAWN: 'tokio4task5spawn5spawn17h', TIMER: '70drop_in_place$LT$core..option..Option'}
GOT = {
    0x64df480: (0x6355830, '_rjem_malloc'), 0x64df490: (0x141e251, 'handle_alloc_error'),
    0x64df4a0: (0x635de30, '_rjem_sdallocx'), 0x64df6e8: (0x141e3a0, 'format_inner'),
    0x64df830: (0x1680c10, 'unwrap_failed'), 0x64df9f0: (0x5c87d50, '4Once4call'),
    0x64df4c0: (0x1680cab, 'panic_in_cleanup'), 0x64e1360: (0x1681e80, 'async_fn_resumed_panic'),
    0x64dfdc8: (0x5ce8da0, '9drop_slow'), 0x64dfdb8: (0x5ce86d0, '9drop_slow'),
}
LOCS = {
    0x6401228: ('library/std/src/sync/once.rs', 159, 50, 'src/sync/once.rs'),
    0x6401480: ('base/src/lu.rs', 215, 36, 'src/scheduled.rs'),
    0x64014c8: ('base/src/lu.rs', 220, 26, 'src/scheduled.rs'),
    0x64014e0: ('base/src/lu.rs', 148, 9, 'driver.rs'),
}
LITERALS = {0x45a024: b'fast', 0x45a174: b'slow', 0x439955: b'\xc0\x01_\xc0\0'}


def objects(directory):
    result = {}
    for path in sorted(directory.glob('sched.sched.*.rcgu.o')):
        obj = reg['Build'](path.read_bytes())
        for (name, sec, pos), (_, info, _, _, _, length) in zip(
                obj.symbols, struct.iter_unpack('<IBBHQQ', obj.data['.symtab']), strict=True):
            if info & 15 == 2 and sec.startswith('.text.') and not pos and length == len(obj.data[sec]):
                require(name not in result, 'duplicate function, use fresh output directory')
                result[name] = obj, sec
    return result


def table(im, obj, sec, dest, owner, roots):
    if dest == 0x6401200:
        require(owner in (*BOXES, 0x15d6310, 0x15d6ef0), 'Once caller')
        words, entries = [0, 8, 8, 0, 0], {24: SHIM, 32: ONCE}
    elif dest == 0x64014a8:
        require(owner == ONCE, 'observer owner')
        words, entries = [0, 168, 8, 0], {0: DROP, 24: OBS}
    else:
        size, expected, release, poll = BOXES[owner]
        require(dest == expected, 'task table')
        words, entries = [0, size, 8, 0], {0: release, 24: poll}
    data = struct.pack('<'+'Q'*len(words), *words)
    require(obj.data[sec] == read(im, dest, len(data)) == data, 'table shape')
    refs = {}
    for p, k, d, (n, sc, v) in obj.operands(sec):
        addr = entries[p]
        label = symbol(obj, n, sc)
        require((k, d, v) == (1, 0, 0) and im.relative()[dest+p] == addr, 'table pointer')
        if owner in BOXES and dest != 0x6401200:
            require('TaskBody' in label and ('drop_in_place' if not p else '4poll') in label,
                    'payload interface')
            if not p:
                (off, kind, add, (name, sect, _)), = obj.operands(sc)
                require((off, kind, add) == (1, 4, -4) and obj.data[sc] == bytes.fromhex('e900000000'),
                        'drop thunk')
                require(roots.setdefault(addr, symbol(obj, name, sect)) == symbol(obj, name, sect),
                        'task drop')
        else:
            require(roots[addr] == label, 'observer or Once slot')
        body = read(im, addr, im.exact_fde(addr)[1]-addr)
        refs[p] = dict(address=addr, symbol=label, target_sha256=digest(body))
    require(refs.keys() == entries.keys(), 'missing method')
    return dict(words=words, slots=refs)


def binding(im, a, obj, pos, kind, d, sym, roots):
    n, sec, v = sym
    dest = cal['disp'](im, a+pos)
    label = symbol(obj, n, sec)
    edge = dict(offset=pos, destination=dest, symbol=label)
    require(d == -4, 'addend')
    if dest == 0x64df508:
        require(kind == 9 and label == cal['imported_data_symbol'](im, dest) == 'memcpy', 'copy')
    elif dest == 0x63f0a50:
        require(kind == 4 and reg['bucket']['plt_import'](im, dest) == label == '_Unwind_Resume', 'unwind')
    elif kind == 9:
        address, marker = GOT[dest]
        require(marker in label and im.relative()[dest] == address, 'GOT')
        require(roots.setdefault(address, label) == label, 'inconsistent GOT symbol')
        edge['resolved'] = address
    elif kind == 4:
        require(roots[dest] == label, 'direct call')
    elif kind == 2 and dest == 0x15ebba0:
        require('$RF$T$u20$as$u20$core..fmt..Display' in label, 'Display')
    elif kind == 2 and dest == 0x64f03d8:
        require('sched4INIT' in sec and obj.data[sec] == read(im, dest, 4) == struct.pack('<I', 3)
                and roots.setdefault(dest, sec) == sec, 'Once state')
    elif kind == 2 and dest in LOCS:
        path, line, col, source = LOCS[dest]
        loc = cal['location'](im, dest, obj, sec, v, {})
        require(im.location(dest, im.relative()) == (path, line, col)
                and loc['source'][0].endswith(source), 'location')
        edge['location'] = loc
    elif kind == 2 and dest in LITERALS:
        text = LITERALS[dest]
        require(obj.data[sec][v:v+len(text)] == read(im, dest, len(text)) == text, 'template')
        edge['literal'] = text.hex()
    elif kind == 2 and dest == 0x6401498:
        (p, k, add, (_, sc, off)), = obj.operands(sec)
        require((p,k) == (0,1) and obj.data[sec] == read(im, dest, 16) == struct.pack('<QQ',0,24)
                and im.relative()[dest] == 0x469c28 and obj.data[sc][off+add:off+add+24]
                == read(im,0x469c28,24) == b'tokio_scheduled_observer', 'observer name')
    else:
        require(kind == 2 and v == 0, 'table operand')
        edge['table'] = table(im, obj, sec, dest, a, roots)
    return edge


EXPECTED_VALIDATION_TXT_EXACT = ['rustc 1.95.0 (59807616e 2026-04-14)', 'binary: rustc', 'commit-hash: 59807616e1fa2540724bfbac14d7976d7e4a3860', 'commit-date: 2026-04-14', 'host: x86_64-unknown-linux-gnu', 'release: 1.95.0', 'LLVM version: 22.1.2', 'Offline build a', 'Rejected 16 opcode changes, 14 method changes, 10 GOT changes and 16 data changes. Detected 166 redirects.', '12 caller sites, five payload layouts, two observers.', "Foundation {'bytes': 1726, 'raw_equal_bytes': 1309, 'relocation_bytes': 444, 'non_relocation_bytes': 1282, 'equal_non_relocation_bytes': 1282, 'windows': 8, 'raw_equal_windows': 0, 'relocation_qualified_windows': 8}", "Dependencies {'bytes': 1166, 'raw_equal_bytes': 963, 'relocation_bytes': 220, 'non_relocation_bytes': 946, 'equal_non_relocation_bytes': 946, 'windows': 8, 'raw_equal_windows': 0, 'relocation_qualified_windows': 8}", 'Unmatched 0x15d6730 135 1733', 'Unmatched 0x15d5cb0 953 955', 'Unmatched 0x15ca9e0 548 586', 'Unmatched 0x15df190 210 136', 'Offline build b', 'Rejected 16 opcode changes, 14 method changes, 10 GOT changes and 16 data changes. Detected 166 redirects.', '12 caller sites, five payload layouts, two observers.', "Foundation {'bytes': 1726, 'raw_equal_bytes': 1309, 'relocation_bytes': 444, 'non_relocation_bytes': 1282, 'equal_non_relocation_bytes': 1282, 'windows': 8, 'raw_equal_windows': 0, 'relocation_qualified_windows': 8}", "Dependencies {'bytes': 1166, 'raw_equal_bytes': 963, 'relocation_bytes': 220, 'non_relocation_bytes': 946, 'equal_non_relocation_bytes': 946, 'windows': 8, 'raw_equal_windows': 0, 'relocation_qualified_windows': 8}", 'Unmatched 0x15d6730 135 1733', 'Unmatched 0x15d5cb0 953 955', 'Unmatched 0x15ca9e0 548 586', 'Unmatched 0x15df190 210 136', 'test scheduled::tests::both_zeros_bypass_timer_but_positive_subnanosecond_waits ... ok', 'test scheduled::tests::unnamed_tasks_detach_without_initialization ... ok', 'test scheduled::tests::failed_initializer_drops_the_user_task_and_poisons_the_guard ... ok', 'test scheduled::tests::first_handoff_installs_both_timers_in_order ... ok', 'test scheduled::tests::observer_rearms_only_after_completion ... ok', 'test result: ok. 35 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 5 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 5 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 11 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 4 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 11 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.27s', 'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 5 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.19s', 'test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 6 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s', 'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 4 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 6 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s']

def validation_txt_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_VALIDATION_TXT_EXACT else 'validation.txt'


def verify(im, index):
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if validation_txt_exact_mismatch(open(_exact_dir / 'validation.txt').read().splitlines()):
        raise AssertionError('validation.txt exact mismatch')
    roots, records, raw = {}, [], bytearray()
    for a, (part, _, _) in METHODS.items():
        length = im.exact_fde(a)[1]-a
        roots[a], = [n for n,(b,s) in index.items() if part in n and len(b.data[s]) == length
                     and (a not in BOXES or int.from_bytes(b.data[s][21:25], 'little') == BOXES[a][0])]
    gaps = []
    for a, marker in GAPS.items():
        roots[a], = [n for n in index if marker in n]
        obj, sec = index[roots[a]]
        body = obj.data[sec]
        target = read(im, a, im.exact_fde(a)[1]-a)
        gaps.append(dict(start=a, symbol=roots[a], target_hex=target.hex(), source_hex=body.hex(),
                         operands=[[p,k,d] for p,k,d,_ in obj.operands(sec)]))
    for a, (_, method, dep) in METHODS.items():
        obj, sec = index[roots[a]]
        row, body = cal['body_record'](im, a, roots[a], index)
        require(row['comparison']['relocation_qualified'], f'body {a:#x}')
        links = [binding(im, a, obj, *op, roots) for op in obj.operands(sec)]
        require(len(links) == len(row['relocations']), 'binding count')
        records.append(dict(**row, source_offset=len(raw), method=method, dependency=dep, bindings=links))
        raw.extend(body)
    return dict(target_sha256=SHA256, records=records, unmatched=gaps), raw


def callers(im):
    sites = {
        0x1534f75: (0x1534ed0, 0x15d6230), 0x2cb92d4: (0x2cb6500, 0x2a90f00),
        0x2cb9751: (0x2cb6500, 0x2a911a0), 0x2cbdd32: (0x2cbbbe0, 0x2a90fe0),
        0x2cbe5b4: (0x2cbbbe0, 0x2a910c0),
        **{s: (0x2aeaef0, 0x15d6310) for s in (0x2aedd45, 0x2aee220)},
        0x2e06cba: (0x2e06ac0, 0x15d6ef0), 0x2e0703a: (0x2e06e40, 0x15d6ef0),
        0x5a7cc6c: (0x5a7c7d0, 0x15d6ef0), 0x5a81fa5: (0x5a81ed0, 0x15d6ef0),
        0x5a82036: (0x5a81ed0, 0x15d6ef0),
    }
    result = []
    for site, (parent, dest) in sites.items():
        opcode = b'\xe8' if dest in BOXES else (b'\xff\x25' if site == 0x5a82036 else b'\xff\x15')
        size = len(opcode)+4
        start, end = im.exact_fde(parent)
        code = read(im, site, size)
        addr = cal['disp'](im, site+len(opcode))
        require(start <= site <= end-size and code.startswith(opcode), 'caller site')
        require((addr if dest in BOXES else im.relative()[addr]) == dest, 'caller destination')
        result.append(dict(caller=parent, site=site, code=code.hex(), destination=dest))
    return result


def controls(im, index, data):
    from copy import copy
    changed = copy(im)
    changed.blob = bytearray(im.blob)
    changed.relative_map = im.relative().copy()
    def reject(a, reason, relative=False):
        buf, pos = (changed.relative_map, a) if relative else (changed.blob, im.offset(a))
        buf[pos] ^= 1
        try:
            verify(changed, index)
        except ValueError as exc:
            require(reason in str(exc), str(exc))
        else:
            raise ValueError(f'accepted {a:#x}')
        finally:
            buf[pos] ^= 1

    tables, fields = set(), 0
    for row in data['records']:
        a = row['start']
        reject(a, 'body')
        for link in row['bindings']:
            site = a+link['offset']
            changed.blob[im.offset(site)] ^= 1
            require(cal['disp'](changed, site) != link['destination'], 'undetected redirect')
            changed.blob[im.offset(site)] ^= 1
            fields += 1
            if 'table' in link:
                tables.update(link['destination']+p for p in link['table']['slots'])
    require(len(tables) == 14, 'method count')
    for slot in tables:
        reject(slot, 'table pointer', True)
    for slot in GOT:
        reject(slot, 'GOT', True)
    for site in LITERALS:
        reject(site, 'template')
    for site in LOCS:
        reject(site+16, 'location')
    reject(0x64f03d8, 'Once state')
    reject(0x469c28, 'observer name')
    for site in [0x6401200, 0x64014a8, *(v[1] for v in BOXES.values())]:
        reject(site+8, 'table shape')
    print(f"Rejected {len(data['records'])} opcode changes, {len(tables)} method changes, "
          f"{len(GOT)} GOT changes and 16 data changes. Detected {fields} redirects.")


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('out', type=Path)
    parser.add_argument('--save', action='store_true')
    args = parser.parse_args()
    image, funcs = load_image(), objects(args.out)
    result, source = verify(image, funcs)
    result['incoming'] = callers(image)
    controls(image, funcs, result)
    for fn, contents in [('records.json', json.dumps(result, indent=2)+'\n'),
                         ('rebuilt.hex', source.hex()+'\n')]:
        path = HERE / fn
        if args.save:
            path.write_text(contents)
        else:
            require(path.read_text() == contents, f'changed {fn}')
    print(len(result['incoming']), 'caller sites, five payload layouts, two observers.')
    for dep in (False, True):
        print('Dependencies' if dep else 'Foundation', summarize(
            [r['comparison'] for r in result['records'] if bool(r['dependency']) == dep]))
    for gap in result['unmatched']:
        print('Unmatched', hex(gap['start']), len(gap['source_hex'])//2, len(gap['target_hex'])//2)
