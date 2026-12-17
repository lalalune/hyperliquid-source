"""RE-012. Timestamp serializer and TCP writer ownership on Linux x86-64 node #115."""
import argparse
import json
from pathlib import Path
import runpy
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
TASKS = HERE.parent / 'RE-012-node115-report-timers'
ENDPOINTS = HERE.parent / 'RE-012-node115-report-endpoints'
sys.path.insert(0, str(HERE.parent / 'RE-012-node115-registry-keys'))
from replay import SHA256, Object, Units, compare, displacement, image, require, row, sha, stable
from abci_greeting_115 import eh_frame_records, parse_lsda, sections

STAMP, DISPLAY, TABLE, ERROR = 0x4779470, 0x4783120, 0x6496c30, 0x4779250
DROP, STR, CHAR, FMT = 0x4779240, 0x4778550, 0x4779170, 0x4779220
ESCAPE, RESERVE, LOCATION, UNWIND = 0x4778320, 0x4787e90, 0x6496c60, 0x63f0a50
METHODS = {0: DROP, 24: STR, 32: CHAR, 40: FMT}
GOT = {
    0x64df6f0: ('4core3fmt5write', 0x1680500),
    0x64e13c8: ('serde_json5error5Error2io', 0x5c54780),
    0x64df770: ('6option13expect_failed', 0x1680bd0),
    0x64df4c0: ('panicking16panic_in_cleanup', 0x1680cab),
}
DIRECT = {
    DISPLAY: 'Display$GT$3fmt', ERROR: 'std..io..error..Error$GT$',
    RESERVE: 'reserve21do_reserve_and_handle', ESCAPE: 'format_escaped_str_contents',
}
OPERANDS = {
    STAMP: [DISPLAY, TABLE, 0x43b857, 0x64df6f0, ERROR, RESERVE, 0x64e13c8,
            RESERVE, 0x7e1775, LOCATION, 0x64df770, ERROR, UNWIND, 0x64df4c0],
    DROP: [ERROR], STR: [ESCAPE], FMT: [TABLE, 0x64df6f0], CHAR: [ESCAPE],
}


def compile_serializer(directory, messages):
    # Pick only the dependency artifacts emitted by this locked reporting build.
    deps = (directory/'release/deps').resolve()
    args = ['rustc', '+1.95.0', '--edition=2024', '--crate-type=lib', '--emit=obj',
            '-Copt-level=3', '-Ccodegen-units=1', '-Coverflow-checks=yes',
            '-Crelocation-model=pie', '-L', 'dependency='+str(deps)]
    rows = [json.loads(line) for line in messages.read_text().splitlines()]
    for name in ('net_utils', 'serde', 'serde_json', 'chrono', 'tikv_jemallocator'):
        lib, = (Path(f).resolve() for r in rows if r['reason'] == 'compiler-artifact'
                and r['target']['name'] == name for f in r['filenames'] if f.endswith('.rlib'))
        require(lib.parent == deps and lib.name.startswith('lib'+name+'-'), name)
        args.extend(['--extern', name+'='+str(lib)])
    out = directory/'serializer.o'
    subprocess.run(args+[str(HERE/'serializer.rs'), '-o', str(out)], check=True)
    return Object(out)


def adapter(im, u, obj):
    symbol, = (sym for sym in obj.symbols if 'NaiveDateTime$GT$9serialize' in sym[0] and sym[4] == 2)
    funcs = {STAMP: u.func(obj, symbol)}
    _, _, sec, code = funcs[STAMP]
    require(len(code) == 336, 'timestamp extent')
    (_, k, add, pointer), = (r for r in obj.rela(sec) if r[0] == 115)
    owner, s, pos = u.data(obj, pointer)
    raw = owner.data[s][pos:]
    require((k, add) == (2, -4) and raw == im.read(TABLE, 48) ==
            struct.pack('<6Q', 0, 24, 8, 0, 0, 0), 'formatter layout')
    refs = list(owner.rela(s))
    require([(o-pos, t, a) for o, t, a, _ in refs] == [(i, 1, 0) for i in METHODS], 'method fields')
    info = dict(start=TABLE, contents=raw.hex(), methods=[])
    for (_, _, _, sym), (off, dest), name in zip(
            refs, METHODS.items(), ['drop_in_place', '9write_str', '10write_char', '9write_fmt'], strict=True):
        method = u.func(owner, sym)
        require(name in method[1] and im.relative()[TABLE+off] == dest, 'method binding')
        funcs[dest] = method
        info['methods'].append(dict(offset=off, symbol=stable(method[1]), target=im.exact_fde(dest)))
    return funcs, info, pointer


def bind(im, u, pc, fn, body, rel, dest, pointer):
    off, k, add, sym = rel
    name = stable(sym[0])
    require(add == -4 and displacement(pc, body, off) == dest, f'operand {pc+off:#x}')
    out = dict(offset=off, symbol=name, destination=dest)
    obj = fn[0]
    if dest in DIRECT:
        require(k == (2 if dest == DISPLAY else 4) and DIRECT[dest] in name, 'helper binding')
        child = u.func(obj, sym)
        out.update(target=im.exact_fde(dest), child_sha256=sha(child[3]), child_size=len(child[3]))
    elif dest in GOT:
        fragment, entry = GOT[dest]
        require(k == 9 and fragment in name and im.relative()[dest] == entry, 'GOT binding')
        out['target'] = im.exact_fde(entry)
    elif dest == UNWIND:
        stub = im.read(dest, 6)
        slot = displacement(dest, stub, 2)
        require(k == 4 and stub[:2] == b'\xff\x25' and im.imports[slot] == name == '_Unwind_Resume',
                'dynamic unwind transfer')
        out['import_slot'] = slot
    elif dest == TABLE:
        require(k == 2 and u.data(obj, sym) == u.data(obj, pointer), 'shared vtable')
    elif dest == LOCATION:
        owner, sec, pos = u.data(obj, sym)
        (field, typ, a, file), = owner.rela(sec)
        require(k == 2 and (field-pos, typ) == (0, 1), 'source pointer')
        length, line, col = struct.unpack_from('<QII', owner.data[sec], pos+8)
        src, s, start = u.data(owner, file)
        source = src.data[s][start+a:start+a+length]
        target, tl, tc = im.location(LOCATION, im.relative())
        require((line, col) == (tl, tc) == (451, 52) and target.endswith('/serde_json/src/ser.rs')
                and source.endswith(b'/serde_json-1.0.154/src/ser.rs'), 'serializer error location')
        out.update(target=target, line=line, column=col)
    else:
        owner, sec, pos = u.data(obj, sym)
        lit = {0x7e1775: b'there should be an error', 0x43b857: b'\xc0\x00'}[dest]
        require(k == 2 and owner.data[sec][pos:pos+len(lit)] == im.read(dest, len(lit)) == lit, 'literal')
        out['literal'] = lit.hex()
    return out


def verify_serializer(im, u, obj):
    funcs, table, pointer = adapter(im, u, obj)
    results = dict(target_sha256=SHA256, table=table, records=[], supporting=[], unmatched=[])
    changes = redirects = 0
    raw = bytearray()
    for pc, refs in OPERANDS.items():
        fn = funcs[pc]
        r = row(im, u, pc, fn, len(raw))
        r['binary'] = 'serializer.o'
        require(r['comparison']['relocation_qualified'], f'code {pc:#x}')
        raw.extend(fn[3])
        body = bytes.fromhex(r['target'])
        r['bindings'] = []
        mask = set()
        for rel, dest in zip(fn[0].rela(fn[2]), refs, strict=True):
            r['bindings'].append(bind(im, u, pc, fn, body, rel, dest, pointer))
            mask.update(range(rel[0], rel[0]+4))
            bad = bytearray(body)
            bad[rel[0]] ^= 1
            require(compare(fn[3], bad, r['relocations'])['relocation_qualified'], 'relocation mask')
            try:
                bind(im, u, pc, fn, bad, rel, dest, pointer)
            except ValueError:
                redirects += 1
            else:
                raise ValueError('redirect accepted')
        for i in set(range(len(body)))-mask:
            bad = bytearray(body)
            bad[i] ^= 1
            require(not compare(fn[3], bad, r['relocations'])['relocation_qualified'], 'byte mutation')
            changes += 1
        results['supporting' if pc == CHAR else 'records'].append(r)
    require(u.child(funcs[STAMP], 182, 'Error') == u.child(funcs[STAMP], 318, 'Error') ==
            u.child(funcs[DROP], 9, 'Error'), 'same error drop')
    require(u.child(funcs[STR], 8, 'escaped') == u.child(funcs[CHAR], 154, 'escaped'),
            'same string escaping')
    require(u.child(funcs[STAMP], 218, 'reserve') == u.child(funcs[STAMP], 269, 'reserve'),
            'same reserve')
    results['controls'] = dict(unmasked=changes, redirects=redirects)
    return results, raw


TRAFFIC, LZ4, TOTAL = 0x476f920, 0x476f4a0, 0x476f710
T_POLL, L_POLL = 0x4781880, 0x4784e90


def native(im):
    # Recheck both task vtables, all three writers, their UTC calls and
    # transfers to the line framers, timestamp encoder and record writer.
    packet = runpy.run_path(str(TASKS/'proof.py'))
    prior = packet['native'](im)
    require(json.loads(json.dumps(prior)) == json.loads((TASKS/'records.json').read_text())['native'],
            'report tasks')
    spans = {
        0x4781d05: '488d7c2420488d5424304889de',
        0x4785339: '488d7c2410488d5424304889de',
        0x47853b0: '488d7c2410488d5424304889de',
        0x476f73a: '8b430889842498000000488b034889842490000000410f10070f118424a0000000498b471048898424b0000000',
        0x476f85b: '488b0348894424088b430889442410488d9424900000004c89ff',
        0x4781e9f: '4889442410eb13', 0x478550a: '48890424eb56',
        0x4785510: '488904244d85f6754d488bb424a00000004885f67440488bbc24a800000048c1e60531d2',
    }
    for pc, ret, publish in [(TRAFFIC, 0x476fb0b, 0x476fa9b), (LZ4, 0x476f68b, 0x476f61b),
                             (TOTAL, 0x476f8cc, 0x476f87a)]:
        spans[pc+17] = '4989d74989f64889fb'
        spans[ret] = '4889d84881c4b8000000'
        spans[publish] = '8b4308418986a4000000488b034989869c0000004180beaa00000000'
    for pc, shift in [(TRAFFIC, '04'), (LZ4, '05')]:
        spans[pc+32] = '498b47104889442478410f10070f11442468488b0348894424588b430889442460'
        spans[pc+0x15f] = '488b0348894424108b430889442418488d5424584c89ff'
        free = '488b7424684885f67411488b7c247048c1e6'+shift+'31d2'
        spans[pc+0x1d0] = free
        spans[pc+0x236] = '4889c3498b374885f67424498b7f08eb124889c3'+free
    for pc, data in spans.items():
        require(im.read(pc, len(data)//2).hex() == data, f'timestamp or cleanup {pc:#x}')
    calls = []
    for flush in (0x476facf, 0x476f64f, 0x476f8ae):
        for off, target in [(0, 0x14c3950), (8, 0x1533e80)]:
            data = im.read(flush+off, 5)
            require(data[0] == 0xe8 and displacement(flush+off, data, 1) == target, 'flush')
            calls.append(dict(pc=flush+off, instruction=data.hex(), target=im.exact_fde(target)))
    for pc in [0x476fb05, 0x476fb7f, 0x476f685, 0x476f6ff, 0x4785534]:
        data = im.read(pc, 6)
        require(data[:2] == b'\xff\x15' and displacement(pc, data, 2) == 0x64df4a0
                and im.relative()[0x64df4a0] == 0x635de30, 'sized free')
        calls.append(dict(pc=pc, instruction=data.hex(), target=im.exact_fde(0x635de30)))
    # The call-site tables distinguish a failed UTC read, a failure after
    # moving the rows and the replacement-writer cleanup landing.
    wanted = {
        T_POLL: {0x4781d12: 0x4781e9f, 0x4781dfa: 0x4781e3c},
        L_POLL: {0x4785346: 0x478550a, 0x47853bd: 0x4785510},
        TRAFFIC: {0x476f93a: 0x476fb56, 0x476f980: 0x476fb67, 0x476fa25: 0x476fb20,
                  0x476fa96: 0x476fb67, 0x476fad7: 0x476fb67},
        LZ4: {0x476f4ba: 0x476f6d6, 0x476f500: 0x476f6e7, 0x476f5a5: 0x476f6a0,
              0x476f616: 0x476f6e7, 0x476f657: 0x476f6e7},
        TOTAL: {0x476f734: None, 0x476f7fe: 0x476f8e1, 0x476f875: None},
    }
    secs = sections(im.blob)
    unwind = []
    for f in eh_frame_records(im.blob, secs)[1]:
        start = f['start']
        if start not in wanted:
            continue
        require(im.exact_fde(start) == (start, f['end']), 'unwind extent')
        entries = parse_lsda(im.blob, secs, f)
        for site, landing in wanted[start].items():
            r, = (r for r in entries if r['start'] <= site < r['end'])
            require(r['landing'] == landing and r['action'] == 0 and
                    im.read(site, 1) in (b'\xe8', b'\xff'), f'landing at {site:#x}')
            unwind.append(dict(r, raw=r['raw'].hex(), function=start, site=site))
    require(len(unwind) == sum(map(len, wanted.values())), 'all call sites')
    return dict(calls=calls, unwind=unwind, spans=[dict(pc=p, data=s) for p, s in sorted(spans.items())],
                task_evidence=sha((TASKS/'records.json').read_bytes()))


def earlier(folder):
    prev = json.loads((folder/'records.json').read_text())
    require(prev['target_sha256'] == SHA256, folder.name)
    return {r['start']: r for k in ('records', 'supporting', 'unmatched') for r in prev.get(k, [])}


def retain(im, u, fns, folder):
    # These bodies have not changed. Compare the whole object section,
    # relocation mask and target with each previously published result.
    saved = earlier(folder)
    for pc, fn in fns.items():
        before = saved[pc]
        now = row(im, u, pc, fn, before['source_offset'])
        if 'binary' not in before:
            del now['binary']
        now = json.loads(json.dumps(now))
        require(all(before[k] == v for k, v in now.items()), f'prior body {pc:#x}')
    return dict(packet=folder.name, evidence_sha256=sha((folder/'records.json').read_bytes()),
                starts=list(fns))


def existing_helpers(im, u, tables, tasks):
    releases = {}
    for i, table in enumerate((tasks['TRAFFIC'], tasks['LZ4'])):
        _, d, _, outer, wait, sleep, timer, writer = table
        drop, poll = tables[table]
        delay = u.child(poll, (80, 83)[i], '13sleep_seconds28')
        releases.update({
            d: drop, outer: u.child(poll, (57, 60)[i], 'listener..sleep_seconds'),
            sleep: u.child(delay, 904, 'tokio..time..sleep..Sleep'),
            wait: u.child(delay, 928, 'listener..wait'),
            timer: u.child(drop, 105, 'tokio..runtime..Timer'),
            writer: u.child(drop, 120, 'daily_liner..DailyLiner'),
        })
        require(u.child(poll, (410, 461)[i], 'daily_liner..DailyLiner') == releases[writer]
                and u.child(poll, (166, 169)[i], 'tokio..runtime..Timer') == releases[timer],
                'poll and drop disagree')
    tp = tables[tasks['TRAFFIC']][1]
    first = u.child(tp, 318, 'insertion_sort_shift_left')
    main = u.child(tp, 337, 'driftsort_main')
    drift = u.child(main, 168, '5drift4sort')
    quick = u.child(drift, 357, 'quicksort9quicksort')
    small = u.child(quick, 2272, 'small_sort_general_with_scratch')
    sort = {0x4768f00: first, 0x476c990: main, 0x4787550: drift, 0x476ccf0: quick,
            0x47678b0: u.child(quick, 287, 'median3_rec'), 0x4769010: small,
            0x4768060: u.child(small, 160, 'sort4_stable'),
            0x47689b0: u.child(small, 90, 'sort8_stable')}
    return [retain(im, u, releases, TASKS),
            retain(im, u, sort, HERE.parent/'RE-012-node115-traffic-sort')]


def writers(im, u, older):
    tasks = runpy.run_path(str(TASKS/'proof.py'))
    tables = tasks['vtables'](u)
    tp, lp = (tables[tasks[name]][1] for name in ('TRAFFIC', 'LZ4'))
    offsets = (220, 233, 276) if older else (241, 254, 297)
    paths = [u.child(poll, off, '4logs5write') for poll, off in zip((tp, lp, lp), offsets, strict=True)]
    require(len({f[1] for f in paths}) == 3, 'three payloads')
    frames, source = [], []
    for f, width in zip(paths, [4, 5, None], strict=True):
        obj, _, sec, raw = f
        utc = u.child(f, 20, 'Utc3now')
        frame = u.child(f, 72, 'DailyLiner10write_with')
        frames.append(frame)
        rel = [(o, k, a, stable(s[0])) for o, k, a, s in obj.rela(sec)]
        if width:
            require(len(raw) == 168 and raw[91:95] == raw[148:152] == b'\x48\xc1\xe6'+bytes([width])
                    and rel[2:] == [(99, 9, -4, '_rjem_sdallocx'), (156, 9, -4, '_rjem_sdallocx'),
                                    (164, 4, -4, '_Unwind_Resume')], 'release after write or unwind')
        else:
            require(len(raw) == 86 and len(rel) == 2, 'aggregate has no owned vector')
        source.append(dict(clock=sha(utc[3]), calls=rel, writer=sha(frame[3]), size=len(frame[3])))
    collect = [u.child(f, n, '11collect_str') for f, n in
               zip(frames, [391, 391, 396 if older else 384], strict=True)]
    require(collect[0] == collect[1] == collect[2], 'one time formatter')
    adapter = u.child(collect[0], 83, 'Display$GT$3fmt')
    traffic, lz4 = [u.child(f, 450, '11collect_seq') for f in frames[:2]]
    keys = [u.child(f, n, 'RegistryKey$GT$9serialize') for f, offsets_ in
            [(traffic, [96, 525]), (lz4, [96, 757] if older else [106, 599])] for n in offsets_]
    require(all(f == keys[0] for f in keys), 'endpoint identity')
    floats = [u.child(f, n, 'write_to_zmij_buffer') for f, fields in
              [(traffic, [266, 664]), (lz4, [506, 1130] if older else [325, 794]),
               (frames[2], [885 if older else 759])] for n in fields]
    require(all(f == floats[0] for f in floats), 'float identity')
    ip = u.child(keys[0], 199, 'Ipv4Addr$GT$9serialize')
    escape = u.child(keys[0], 136, 'format_escaped_str_contents')
    require(u.child(ip, 537, 'format_escaped_str_contents') == escape, 'shared escaping')
    helpers = {0x4772bc0: ip, ESCAPE: escape, DISPLAY: adapter, 0x5d0e4c0: floats[0],
               0x1628bc0: u.child(adapter, 21, 'NaiveDate$u20$as'),
               0x162a760: u.child(adapter, 77, 'NaiveTime$u20$as')}
    report = dict(offsets=offsets, writers=source,
                  retained=[retain(im, u, helpers, HERE.parent/'RE-012-node115-tcp-reports')])
    if older:
        earlier_endpoint = json.loads((ENDPOINTS/'writers.json').read_text())['endpoint']
        require(keys[0][3].hex() == earlier_endpoint['body'], '1.52.3 endpoint')
    else:
        report['retained'].extend(existing_helpers(im, u, tables, tasks))
        one = u.child(frames[2], 554, '17serialize_element')
        require(u.child(frames[2], 568, '17serialize_element') == one, 'integer pair')
        report['retained'].append(retain(im, u, {
            0x4781f10: keys[0], 0x47775c0: traffic, 0x4776de0: lz4, STAMP: collect[0],
            RESERVE: u.child(keys[0], 560, 'do_reserve_and_handle'), 0x4776000: one}, ENDPOINTS))
    return report, dict(zip([T_POLL, L_POLL, TRAFFIC, LZ4, TOTAL], [tp, lp]+paths, strict=True))


def run(directory, messages, legacy):
    u = Units(directory, 'tcp-reports')
    im = image()
    result, raw = verify_serializer(im, u, compile_serializer(directory, messages))
    result['native'] = native(im)
    result['active'], current = writers(im, u, False)
    other = Units(legacy, 'tcp-reports')
    result['older_profile'], before = writers(im, other, True)
    result['alternative'] = []
    for group, units, paths in [('unmatched', u, current), ('alternative', other, before)]:
        for pc, fn in paths.items():
            if group == 'alternative' and pc in (TRAFFIC, LZ4, TOTAL):
                require(fn[3] == current[pc][3], 'writer changed between profiles')
                continue
            info = row(im, units, pc, fn, len(raw))
            require(info['comparison'] is None, 'reassess writer or task')
            result[group].append(info)
            raw.extend(fn[3])
    return result, raw


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ('directory', 'messages', 'legacy'):
        parser.add_argument(arg, type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    result, raw = run(args.directory, args.messages, args.legacy)
    for filename, data in [('records.json', json.dumps(result, indent=2)+'\n'),
                           ('rebuilt.hex', raw.hex()+'\n')]:
        if args.write:
            (HERE/filename).write_text(data)
        else:
            require((HERE/filename).read_text() == data, filename+' differs')
    print(SHA256, result['controls'], len(result['native']['unwind']), 'unwind sites')
    for label in ('records', 'supporting', 'unmatched', 'alternative'):
        for r in result[label]:
            cmp = r['comparison']
            print(label, hex(r['start']), r['end']-r['start'], r['source_size'],
                  (cmp['raw_equal_bytes'], cmp['non_relocation_bytes']) if cmp else 'extent mismatch')
    for profile in ('active', 'older_profile'):
        print(profile, sum(len(r['starts']) for r in result[profile]['retained']), 'prior bodies')
